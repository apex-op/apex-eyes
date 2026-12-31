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

    # Accessibility, zero-flash initial state (UNIT-11), and unified card layout (UNIT-17).
    assert len(re.findall(r"<section\b", popup_html)) == 2
    assert "origin-caption" not in popup_html
    assert "originCaption" not in (BADGE_DIR / "popup.js").read_text(encoding="utf-8")
    assert "kill-row" not in popup_html
    assert "min-height: 16px" not in popup_html
    assert "@font-face" not in popup_html
    assert "<link" not in popup_html.lower()

    for layout_token in (
        "--card-border: 1px;",
        "--card-pad: 14px;",
        "--card-inset: calc(var(--card-border) + var(--card-pad));",
        "padding: 0 var(--card-inset) 12px;",
        "border: var(--card-border) solid var(--border-subtle);",
        "padding: var(--card-pad);",
        ".kill-footer {",
        "border-top: 1px solid var(--border-subtle);",
        "margin: 8px 0 0;",
        ".message:empty {",
        "height: 0;",
        "overflow: hidden;",
        ".btn-grant-host[hidden]",
    ):
        assert layout_token in popup_html, f"Expected layout token {layout_token!r} in popup.html"
    assert ".message[hidden]" not in popup_html
    assert "statusMessage.hidden" not in (BADGE_DIR / "popup.js").read_text(encoding="utf-8")

    status_chip_match = re.search(r'<span\b[^>]*\bid="status-chip"[^>]*>', popup_html)
    assert status_chip_match is not None, "#status-chip element missing from popup.html"
    status_chip_tag = status_chip_match.group(0)
    assert 'role="status"' in status_chip_tag
    assert 'aria-live="polite"' in status_chip_tag
    assert 'aria-atomic="true"' in status_chip_tag
    assert '<span class="status-dot" aria-hidden="true"></span>' in popup_html

    grant_host_match = re.search(r'<button\b[^>]*\bid="grant-host-btn"[^>]*>', popup_html)
    assert grant_host_match is not None, "#grant-host-btn element missing from popup.html"
    assert re.search(r"\bhidden\b", grant_host_match.group(0)) is not None

    status_message_match = re.search(r'<p\b[^>]*\bid="status-message"[^>]*>', popup_html)
    assert status_message_match is not None, "#status-message element missing from popup.html"
    status_message_tag = status_message_match.group(0)
    assert 'role="status"' in status_message_tag
    assert 'aria-live="polite"' in status_message_tag
    assert re.search(r"\bhidden\b", status_message_tag) is None

    settings_panel_match = re.search(r'<section\b[^>]*\bid="settings-panel"[^>]*>', popup_html)
    assert settings_panel_match is not None, "#settings-panel element missing from popup.html"
    assert re.search(r"\bhidden\b", settings_panel_match.group(0)) is not None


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
            { ok: false, code: shared.KILL_ERROR_CODES.TIMEOUT_ERROR },
            { ok: false, code: shared.KILL_ERROR_CODES.INTERNAL_ERROR },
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

          // Throwing sendKill() must map to INTERNAL_ERROR ("Error"),
          // NOT NETWORK_ERROR ("Unreachable").
          const ctrlThrow = shared.createKillSwitchController({
            sendKill: async () => { throw new Error("worker died"); },
            setTimer,
            clearTimer,
          });
          await ctrlThrow.handleClick();
          const throwState = await ctrlThrow.handleClick();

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
            throwState,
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
        "Timed out",
        "Error",
    ]
    assert result["throwState"]["status"] == "error"
    assert result["throwState"]["label"] == "Error"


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
          const liveFastFail = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { throw new TypeError("Failed to fetch"); },
          });
          const liveStorageFail = await sw.handleLiveStatusRequest({
            storage: { async get() { throw new Error("storage offline"); } },
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { throw new Error("should not fetch"); },
          });
          const livePermCheckFail = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { throw new Error("permissions api failed"); } },
            fetchImpl: async () => { throw new Error("should not fetch"); },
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
          const killTimeout = await sw.handleKillRequest({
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
          const killFastFail = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { throw new TypeError("Connection refused"); },
          });

          // --- handleGetStatus never echoes plaintext kill token and reports INTERNAL_ERROR ---
          const localStatus = await sw.handleGetStatus({
            storage: validStorage,
            permissions: { async contains() { return true; } },
          });
          const localStatusStorageFail = await sw.handleGetStatus({
            storage: { async get() { throw new Error("storage offline"); } },
            permissions: { async contains() { return true; } },
          });
          const localStatusPermFail = await sw.handleGetStatus({
            storage: validStorage,
            permissions: { async contains() { throw new Error("perm check failed"); } },
          });

          // --- reconcileOrphanHostPermissions ---
          const activePermSet = new Set([
            "https://eyes.example.test/*",
            "https://orphan-1.example.test/*",
            "https://orphan-2.example.test/*",
          ]);
          const reconcileOk = await sw.reconcileOrphanHostPermissions({
            storage: validStorage,
            permissions: {
              async getAll() { return { origins: Array.from(activePermSet) }; },
              async remove({ origins }) {
                for (const o of origins) activePermSet.delete(o);
                return true;
              },
            },
          });

          // Partial revocation when batch returns false on multiple origins.
          const partialRemovedCalls = [];
          const reconcilePartial = await sw.reconcileOrphanHostPermissions({
            storage: validStorage,
            permissions: {
              async getAll() {
                return {
                  origins: [
                    "https://eyes.example.test/*",
                    "https://removable.example.test/*",
                    "https://stuck.example.test/*",
                  ],
                };
              },
              async remove({ origins }) {
                partialRemovedCalls.push(origins.slice());
                if (origins.length > 1) return false;
                return origins[0] === "https://removable.example.test/*";
              },
            },
          });

          // Storage failure fails safe without revoking anything.
          let storageFailRemoveCalled = false;
          const reconcileStorageFail = await sw.reconcileOrphanHostPermissions({
            storage: { async get() { throw new Error("storage error"); } },
            permissions: {
              async getAll() { return { origins: ["https://eyes.example.test/*"] }; },
              async remove() { storageFailRemoveCalled = true; return true; },
            },
          });

          // --- chrome.runtime.onMessage .catch and chrome.permissions.onAdded wiring ---
          const fs = require("fs");
          const vm = require("vm");
          const swListeners = { message: [], permAdded: [] };
          const vmPermSet = new Set([
            "https://eyes.example.test/*",
            "https://stray.example.test/*",
          ]);
          const swSandbox = {
            URL,
            AbortController,
            setTimeout,
            clearTimeout,
            fetch: async () => { throw new Error("unused"); },
            chrome: {
              runtime: {
                id: extId,
                onMessage: { addListener(fn) { swListeners.message.push(fn); } },
              },
              storage: {
                local: {
                  async get() {
                    return {
                      [shared.STORAGE_KEYS.ORIGIN]: "https://eyes.example.test",
                      [shared.STORAGE_KEYS.KILL_TOKEN]: "fixture-kill-token-value",
                    };
                  },
                },
              },
              permissions: {
                async contains() { return true; },
                async getAll() { return { origins: Array.from(vmPermSet) }; },
                async remove({ origins }) {
                  for (const o of origins) vmPermSet.delete(o);
                  return true;
                },
                onAdded: { addListener(fn) { swListeners.permAdded.push(fn); } },
              },
            },
          };
          swSandbox.globalThis = swSandbox;
          swSandbox.self = swSandbox;
          const swCtx = vm.createContext(swSandbox);
          vm.runInContext(fs.readFileSync("./shared.js", "utf8"), swCtx, { filename: "shared.js" });
          vm.runInContext(fs.readFileSync("./service_worker.js", "utf8"), swCtx, {
            filename: "service_worker.js",
          });

          // Trigger chrome.permissions.onAdded and verify stray origin is revoked
          // while the active origin stays granted.
          for (const fn of swListeners.permAdded) {
            fn({ origins: ["https://stray.example.test/*"] });
          }
          for (let i = 0; i < 4; i += 1) {
            await new Promise((resolve) => setImmediate(resolve));
          }
          const vmPermsAfterOnAdded = Array.from(vmPermSet).sort();

          // Force unexpected getter throw on chrome.permissions.contains to exercise all three
          // chrome.runtime.onMessage .catch() handlers -> INTERNAL_ERROR.
          swSandbox.chrome.permissions = {
            get contains() {
              throw new Error("unexpected permissions getter boom");
            },
          };
          const dispatchSwMsg = (type) => new Promise((resolve) => {
            swListeners.message[0]({ type }, popupSender, resolve);
          });
          const onMsgGetStatusErr = await dispatchSwMsg(shared.MSG.GET_STATUS);
          const onMsgLiveErr = await dispatchSwMsg(shared.MSG.CHECK_DAEMON_STATUS);
          const onMsgKillErr = await dispatchSwMsg(shared.MSG.KILL_FUNNEL);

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
            liveFastFail,
            liveStorageFail,
            livePermCheckFail,
            killFetchCount,
            killNotConfigured,
            killPermDenied,
            killSuccess,
            killCapturedUrl,
            killCapturedInit,
            killBad200,
            killAuth403,
            killTimeout,
            killFastFail,
            localStatus,
            localStatusStorageFail,
            localStatusPermFail,
            reconcileOk,
            activePermsAfterReconcile: Array.from(activePermSet).sort(),
            reconcilePartial,
            partialRemovedCalls,
            reconcileStorageFail,
            storageFailRemoveCalled,
            permAddedListenerCount: swListeners.permAdded.length,
            vmPermsAfterOnAdded,
            onMsgGetStatusErr,
            onMsgLiveErr,
            onMsgKillErr,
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
    assert result["liveTimeout"]["code"] == "TIMEOUT_ERROR"
    assert result["liveFastFail"]["code"] == "NETWORK_ERROR"
    assert result["liveStorageFail"]["code"] == "INTERNAL_ERROR"
    assert result["livePermCheckFail"]["code"] == "INTERNAL_ERROR"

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
    assert result["killTimeout"]["code"] == "TIMEOUT_ERROR"
    assert result["killFastFail"]["code"] == "NETWORK_ERROR"

    assert result["localStatus"] == {
        "ok": True,
        "configured": True,
        "origin": "https://eyes.example.test:8443",
        "permissionPattern": "https://eyes.example.test/*",
        "hasToken": True,
        "hasPermission": True,
    }
    assert "fixture-kill-token-value" not in json.dumps(result["localStatus"])
    assert result["localStatusStorageFail"]["ok"] is False
    assert result["localStatusStorageFail"]["code"] == "INTERNAL_ERROR"
    assert result["localStatusPermFail"]["ok"] is False
    assert result["localStatusPermFail"]["code"] == "INTERNAL_ERROR"

    assert result["reconcileOk"] == {
        "ok": True,
        "removed": ["https://orphan-1.example.test/*", "https://orphan-2.example.test/*"],
        "failed": [],
    }
    assert result["activePermsAfterReconcile"] == ["https://eyes.example.test/*"]
    assert result["reconcilePartial"] == {
        "ok": False,
        "removed": ["https://removable.example.test/*"],
        "failed": ["https://stuck.example.test/*"],
    }
    assert len(result["partialRemovedCalls"]) == 3
    assert result["reconcileStorageFail"] == {"ok": False, "removed": [], "failed": []}
    assert result["storageFailRemoveCalled"] is False
    assert result["permAddedListenerCount"] == 1
    assert result["vmPermsAfterOnAdded"] == ["https://eyes.example.test/*"]
    assert result["onMsgGetStatusErr"]["code"] == "INTERNAL_ERROR"
    assert result["onMsgLiveErr"]["code"] == "INTERNAL_ERROR"
    assert result["onMsgKillErr"]["code"] == "INTERNAL_ERROR"


_POPUP_HARNESS_JS = r"""
const fs = require("fs");
const vm = require("vm");
const sharedCode = fs.readFileSync("./shared.js", "utf8");
const popupCode = fs.readFileSync("./popup.js", "utf8");

function makeDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeEl(id, tag = "div", docRef = null) {
  const attrs = {};
  const listeners = {};
  const el = {
    id,
    tagName: tag.toUpperCase(),
    className: "",
    value: "",
    placeholder: "",
    textContent: "",
    disabled: false,
    hidden: false,
    focusCalls: 0,
    children: [],
    focus() {
      this.focusCalls += 1;
      if (docRef) {
        docRef.activeElement = this;
      }
    },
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
    dispatchNoWait(type, evt = {}) {
      const promises = [];
      for (const fn of listeners[type] || []) {
        promises.push(Promise.resolve(fn(evt)));
      }
      return Promise.all(promises);
    },
  };
  return el;
}

function createPopupHarness({
  initialStorage = {},
  initialPermissions = [],
  liveResponse,
  killResponse,
  onSendMessage,
  onStorageGet,
  onStorageSet,
  onStorageRemove,
  onPermRequest,
  onPermRemove,
  onPermGetAll,
} = {}) {
  const storageData = { ...initialStorage };
  const grantedPerms = new Set(initialPermissions);
  const events = [];
  const removedPermissionCalls = [];
  const timers = new Map();
  let nextTimerId = 1;
  let liveCalls = 0;

  const docListeners = {};
  const docObj = {
    activeElement: null,
    getElementById: (id) => elements[id] || null,
    createElement: (tag) => makeEl("", tag, docObj),
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    },
  };

  const elements = {
    "config-form": makeEl("config-form", "form", docObj),
    "settings-panel": makeEl("settings-panel", "section", docObj),
    "settings-toggle": makeEl("settings-toggle", "button", docObj),
    "origin-input": makeEl("origin-input", "input", docObj),
    "token-input": makeEl("token-input", "input", docObj),
    "token-hint": makeEl("token-hint", "div", docObj),
    "save-btn": makeEl("save-btn", "button", docObj),
    "clear-btn": makeEl("clear-btn", "button", docObj),
    "refresh-btn": makeEl("refresh-btn", "button", docObj),
    "status-chip": makeEl("status-chip", "span", docObj),
    "status-chip-label": makeEl("status-chip-label", "span", docObj),
    "repos-list": makeEl("repos-list", "div", docObj),
    "repos-empty": makeEl("repos-empty", "p", docObj),
    "grant-host-btn": makeEl("grant-host-btn", "button", docObj),
    "status-message": makeEl("status-message", "p", docObj),
    "kill-btn": makeEl("kill-btn", "button", docObj),
  };
  // Match popup.html initial DOM state (#status-message stays mounted in a11y tree).
  elements["settings-panel"].hidden = true;
  elements["settings-toggle"].setAttribute("aria-expanded", "false");
  elements["grant-host-btn"].hidden = true;
  elements["token-input"].placeholder = "Paste kill-only token";

  const sandbox = {
    URL,
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    document: docObj,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          const shared = sandbox.ApexEyesShared;
          if (onSendMessage) {
            const handled = onSendMessage(payload, cb, {
              shared,
              storageData,
              grantedPerms,
              chrome: sandbox.chrome,
              nextLiveCall: () => {
                liveCalls += 1;
                return liveCalls;
              },
            });
            if (handled === true) {
              return;
            }
          }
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
            const resp =
              typeof killResponse === "function"
                ? killResponse()
                : killResponse || { ok: true, status: 200 };
            cb(resp);
            return;
          }
          cb({ ok: false, error: "unknown" });
        },
      },
      storage: {
        local: {
          async get(keys) {
            if (onStorageGet) {
              return onStorageGet(keys, storageData);
            }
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
            if (onStorageSet) {
              return onStorageSet(obj, storageData);
            }
            Object.assign(storageData, obj);
          },
          async remove(keys) {
            events.push("storage.remove");
            if (onStorageRemove) {
              return onStorageRemove(keys, storageData);
            }
            for (const k of keys) delete storageData[k];
          },
        },
      },
      permissions: {
        async getAll() {
          if (onPermGetAll) {
            return onPermGetAll(grantedPerms);
          }
          return { origins: Array.from(grantedPerms) };
        },
        async request(req) {
          events.push("permissions.request");
          if (onPermRequest) return onPermRequest(req, grantedPerms, storageData);
          for (const o of req.origins || []) grantedPerms.add(o);
          return true;
        },
        async remove(req) {
          events.push("permissions.remove");
          removedPermissionCalls.push(Array.from(req.origins || []));
          if (onPermRemove) return onPermRemove(req, grantedPerms);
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
    document: docObj,
    chrome: sandbox.chrome,
    docListeners,
    storageData,
    grantedPerms,
    events,
    removedPermissionCalls,
    timers,
    getLiveCalls: () => liveCalls,
    dispatchKeydown(key) {
      let prevented = false;
      const evt = {
        key,
        preventDefault() {
          prevented = true;
        },
      };
      for (const fn of docListeners.keydown || []) {
        fn(evt);
      }
      return prevented;
    },
    async flush() {
      for (let i = 0; i < 3; i += 1) {
        await new Promise((resolve) => setImmediate(resolve));
      }
    },
  };
}
"""


def test_kill_switch_controller_run_id_race_guard() -> None:
    result = _run_node_json(
        """
        const shared = require("./shared.js");

        function makeDeferred() {
          let resolve;
          let reject;
          const promise = new Promise((res, rej) => {
            resolve = res;
            reject = rej;
          });
          return { promise, resolve, reject };
        }

        async function flush() {
          for (let i = 0; i < 8; i += 1) {
            await Promise.resolve();
          }
        }

        (async () => {
          const invalidators = ["resetToIdle", "markStopped", "destroy"];
          const settlements = ["resolveOk", "resolveFail", "reject"];
          const matrix = {};

          for (const inv of invalidators) {
            for (const settle of settlements) {
              const deferred = makeDeferred();
              const timers = new Map();
              let nextTimerId = 1;
              let stateEventsAfterInvalidation = 0;
              let globalStoppedCalls = 0;
              let invalidated = false;

              const ctrl = shared.createKillSwitchController({
                sendKill: () => deferred.promise,
                setTimer: (fn, ms) => {
                  const id = nextTimerId++;
                  timers.set(id, { fn, ms });
                  return id;
                },
                clearTimer: (id) => timers.delete(id),
                onStateChange: () => {
                  if (invalidated) stateEventsAfterInvalidation += 1;
                },
                onGlobalStopped: () => {
                  globalStoppedCalls += 1;
                },
              });

              await ctrl.handleClick(); // idle -> confirming
              const click2Promise = ctrl.handleClick(); // confirming -> stopping
              await flush();

              ctrl[inv]();
              invalidated = true;
              const statusBeforeSettle = ctrl.getState().status;

              if (settle === "resolveOk") {
                deferred.resolve({ ok: true, status: 200 });
              } else if (settle === "resolveFail") {
                deferred.resolve({ ok: false, code: "HTTP_ERROR", status: 500 });
              } else {
                deferred.reject(new Error("worker crashed"));
              }

              await click2Promise;
              await flush();

              matrix[`${inv}:${settle}`] = {
                statusBeforeSettle,
                statusAfterSettle: ctrl.getState().status,
                stateEventsAfterInvalidation,
                globalStoppedCalls,
                pendingTimers: timers.size,
              };
            }
          }

          process.stdout.write(JSON.stringify({ matrix }));
        })();
        """
    )

    expected_status = {
        "resetToIdle": "idle",
        "markStopped": "stopped",
        "destroy": "stopping",
    }
    for inv, expected in expected_status.items():
        for settle in ("resolveOk", "resolveFail", "reject"):
            entry = result["matrix"][f"{inv}:{settle}"]
            assert entry == {
                "statusBeforeSettle": expected,
                "statusAfterSettle": expected,
                "stateEventsAfterInvalidation": 0,
                "globalStoppedCalls": 0,
                "pendingTimers": 0,
            }, f"Race leaked for {inv}:{settle}: {entry}"


def test_popup_one_click_save_settings_collapse_live_status_and_kill_switch() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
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


def test_popup_status_request_seq_out_of_order_and_http_503() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          const baseConfig = {
            initialStorage: {
              apexEyesOrigin: "https://old.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://old.example.test/*",
            },
            initialPermissions: ["https://old.example.test/*"],
          };

          // 1. Slow CHECK_DAEMON_STATUS superseded by Save must not overwrite new origin.
          const saveLiveCallbacks = [];
          const hSave = createPopupHarness({
            ...baseConfig,
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                saveLiveCallbacks.push(cb);
                return true;
              }
              return false;
            },
          });
          await hSave.flush();
          // Initial live check is still in flight (saveLiveCallbacks[0]).
          hSave.elements["origin-input"].value = "https://new.example.test";
          const savePromise = hSave.elements["config-form"].dispatchNoWait("submit", {
            preventDefault() {},
          });
          await hSave.flush();
          // Resolve the NEW origin's live check first, then resolve the stale OLD check late.
          saveLiveCallbacks[1]({ ok: true, active: true, repos: ["new-repo"], status: 200 });
          await savePromise;
          await hSave.flush();
          saveLiveCallbacks[0]({ ok: true, active: true, repos: ["stale-old-repo"], status: 200 });
          await hSave.flush();
          const supersededBySave = {
            chipLabel: hSave.elements["status-chip-label"].textContent,
            chipState: hSave.elements["status-chip"].getAttribute("data-state"),
            repos: hSave.elements["repos-list"].children.map((c) => c.textContent),
            refreshDisabled: hSave.elements["refresh-btn"].disabled,
          };

          // 2. Slow CHECK_DAEMON_STATUS superseded by Clear must not overwrite Not configured
          //    or re-enable Refresh.
          const clearLiveCallbacks = [];
          const hClear = createPopupHarness({
            ...baseConfig,
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                clearLiveCallbacks.push(cb);
                return true;
              }
              return false;
            },
          });
          await hClear.flush();
          await hClear.elements["clear-btn"].dispatch("click");
          await hClear.flush();
          clearLiveCallbacks[0]({ ok: true, active: true, repos: ["stale-repo"], status: 200 });
          await hClear.flush();
          const supersededByClear = {
            chipLabel: hClear.elements["status-chip-label"].textContent,
            chipState: hClear.elements["status-chip"].getAttribute("data-state"),
            refreshDisabled: hClear.elements["refresh-btn"].disabled,
            reposHidden: hClear.elements["repos-list"].hidden,
          };

          // 3. Slow CHECK_DAEMON_STATUS superseded by confirmed Kill Switch must not
          //    overwrite OFF or leave refreshBtn stuck disabled.
          const killLiveCallbacks = [];
          const hKill = createPopupHarness({
            ...baseConfig,
            killResponse: { ok: true, status: 200 },
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                killLiveCallbacks.push(cb);
                return true;
              }
              return false;
            },
          });
          await hKill.flush();
          const refreshDisabledBeforeKill = hKill.elements["refresh-btn"].disabled;
          await hKill.elements["kill-btn"].dispatch("click");
          await hKill.elements["kill-btn"].dispatch("click");
          await hKill.flush();
          const afterKillBeforeLateCheck = {
            chipLabel: hKill.elements["status-chip-label"].textContent,
            chipState: hKill.elements["status-chip"].getAttribute("data-state"),
            refreshDisabled: hKill.elements["refresh-btn"].disabled,
          };
          killLiveCallbacks[0]({ ok: true, active: true, repos: ["stale-on"], status: 200 });
          await hKill.flush();
          const afterLateCheckPostKill = {
            chipLabel: hKill.elements["status-chip-label"].textContent,
            chipState: hKill.elements["status-chip"].getAttribute("data-state"),
            refreshDisabled: hKill.elements["refresh-btn"].disabled,
            reposHidden: hKill.elements["repos-list"].hidden,
          };

          // 4. Slow CHECK_DAEMON_STATUS superseded by a newer Refresh must not re-enable
          //    refreshBtn prematurely or overwrite the newer result.
          const overlapCallbacks = [];
          const hOverlap = createPopupHarness({
            ...baseConfig,
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                overlapCallbacks.push(cb);
                return true;
              }
              return false;
            },
          });
          await hOverlap.flush();
          // Trigger a second refresh while the first is still in flight.
          hOverlap.elements["refresh-btn"].dispatchNoWait("click");
          await hOverlap.flush();
          // Older check settles FIRST while newer check is still in flight.
          overlapCallbacks[0]({ ok: true, active: true, repos: ["older-repo"], status: 200 });
          await hOverlap.flush();
          const midOverlap = {
            chipLabel: hOverlap.elements["status-chip-label"].textContent,
            chipState: hOverlap.elements["status-chip"].getAttribute("data-state"),
            refreshDisabled: hOverlap.elements["refresh-btn"].disabled,
          };
          // Newer check now settles.
          overlapCallbacks[1]({ ok: true, active: true, repos: ["newer-repo"], status: 200 });
          await hOverlap.flush();
          const afterOverlap = {
            chipLabel: hOverlap.elements["status-chip-label"].textContent,
            chipState: hOverlap.elements["status-chip"].getAttribute("data-state"),
            repos: hOverlap.elements["repos-list"].children.map((c) => c.textContent),
            refreshDisabled: hOverlap.elements["refresh-btn"].disabled,
          };

          // 5. HTTP 503 renders Error 503 (data-state="error"), NOT OFF;
          //    502, 504, and NETWORK_ERROR render OFF.
          const statusCodes = [
            {
              key: "http503",
              resp: { ok: false, code: "HTTP_ERROR", status: 503, error: "Server busy (503)." },
            },
            {
              key: "http502",
              resp: { ok: false, code: "HTTP_ERROR", status: 502, error: "Bad Gateway" },
            },
            {
              key: "http504",
              resp: { ok: false, code: "HTTP_ERROR", status: 504, error: "Gateway Timeout" },
            },
            {
              key: "netErr",
              resp: { ok: false, code: "NETWORK_ERROR", error: "Unreachable" },
            },
          ];
          const statusRender = {};
          for (const item of statusCodes) {
            const h = createPopupHarness({ ...baseConfig, liveResponse: item.resp });
            await h.flush();
            statusRender[item.key] = {
              chipLabel: h.elements["status-chip-label"].textContent,
              chipState: h.elements["status-chip"].getAttribute("data-state"),
              emptyText: h.elements["repos-empty"].textContent,
            };
          }

          process.stdout.write(JSON.stringify({
            supersededBySave,
            supersededByClear,
            refreshDisabledBeforeKill,
            afterKillBeforeLateCheck,
            afterLateCheckPostKill,
            midOverlap,
            afterOverlap,
            statusRender,
          }));
        })();
        """
    )

    assert result["supersededBySave"] == {
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["new-repo"],
        "refreshDisabled": False,
    }
    assert result["supersededByClear"] == {
        "chipLabel": "Not configured",
        "chipState": "setup",
        "refreshDisabled": True,
        "reposHidden": True,
    }
    assert result["refreshDisabledBeforeKill"] is True
    assert result["afterKillBeforeLateCheck"] == {
        "chipLabel": "OFF",
        "chipState": "off",
        "refreshDisabled": False,
    }
    assert result["afterLateCheckPostKill"] == {
        "chipLabel": "OFF",
        "chipState": "off",
        "refreshDisabled": False,
        "reposHidden": True,
    }
    assert result["midOverlap"] == {
        "chipLabel": "Checking…",
        "chipState": "checking",
        "refreshDisabled": True,
    }
    assert result["afterOverlap"] == {
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["newer-repo"],
        "refreshDisabled": False,
    }

    assert result["statusRender"]["http503"] == {
        "chipLabel": "Error 503",
        "chipState": "error",
        "emptyText": "Server busy (503).",
    }
    for key in ("http502", "http504", "netErr"):
        assert result["statusRender"][key]["chipLabel"] == "OFF"
        assert result["statusRender"][key]["chipState"] == "off"


def test_popup_orphaned_permissions_auth_recovery_and_kill_reset_on_save() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          // 1. Orphaned host permissions revoked on initial refreshStatus() (keeping active),
          //    on Save (for any newly appearing orphan), and on Clear; no spurious
          //    permissions.remove when no orphans exist.
          const hOrphan = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://active.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://active.example.test/*",
            },
            initialPermissions: [
              "https://active.example.test/*",
              "https://orphan-a.example.test/*",
              "https://orphan-b.example.test/*",
            ],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hOrphan.flush();
          const afterOpenOrphans = {
            granted: Array.from(hOrphan.grantedPerms).sort(),
            removedCalls: hOrphan.removedPermissionCalls.map((c) => c.slice().sort()),
          };
          hOrphan.grantedPerms.add("https://orphan-c.example.test/*");
          hOrphan.elements["origin-input"].value = "https://active.example.test";
          await hOrphan.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hOrphan.flush();
          const afterSaveOrphans = {
            granted: Array.from(hOrphan.grantedPerms).sort(),
            removedCalls: hOrphan.removedPermissionCalls.map((c) => c.slice().sort()),
          };

          // Re-saving same origin with zero orphans must NOT invoke permissions.remove.
          const prevRemoveCount = hOrphan.removedPermissionCalls.length;
          await hOrphan.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hOrphan.flush();
          const noSpuriousRemoveOnSave = hOrphan.removedPermissionCalls.length === prevRemoveCount;

          // Inject an extra orphan into grantedPerms and verify Clear revokes ALL origins.
          hOrphan.grantedPerms.add("https://stray-orphan.example.test/*");
          await hOrphan.elements["clear-btn"].dispatch("click");
          await hOrphan.flush();
          const afterClearAll = {
            granted: Array.from(hOrphan.grantedPerms),
            lastRemoved: hOrphan.removedPermissionCalls[hOrphan.removedPermissionCalls.length - 1]
              .slice()
              .sort(),
          };

          // Clearing again when nothing is granted must NOT call permissions.remove.
          const removeCountAfterClear = hOrphan.removedPermissionCalls.length;
          await hOrphan.elements["clear-btn"].dispatch("click");
          await hOrphan.flush();
          const noSpuriousRemoveOnClear =
            hOrphan.removedPermissionCalls.length === removeCountAfterClear;

          // 2. Stale auth error recovery vs preserving Save's "Saved..." message.
          let liveStep = 0;
          const liveSteps = [
            { ok: false, code: "AUTH_ERROR", status: 401, error: "Kill token unauthorized." },
            { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            { ok: false, code: "AUTH_ERROR", status: 401, error: "Kill token unauthorized." },
            { ok: false, code: "HTTP_ERROR", status: 502, error: "Bad Gateway" },
            { ok: false, code: "AUTH_ERROR", status: 401, error: "Kill token unauthorized." },
            { ok: false, code: "HTTP_ERROR", status: 503, error: "Saturated" },
            { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          ];
          const hAuth = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: () => liveSteps[liveStep++],
          });
          await hAuth.flush();
          const authShown = {
            msg: hAuth.elements["status-message"].textContent,
            tone: hAuth.elements["status-message"].getAttribute("data-tone"),
          };
          await hAuth.elements["refresh-btn"].dispatch("click");
          await hAuth.flush();
          const clearedBy200 = {
            msg: hAuth.elements["status-message"].textContent,
            tone: hAuth.elements["status-message"].getAttribute("data-tone"),
          };
          await hAuth.elements["refresh-btn"].dispatch("click");
          await hAuth.flush();
          await hAuth.elements["refresh-btn"].dispatch("click");
          await hAuth.flush();
          const clearedBy502 = {
            msg: hAuth.elements["status-message"].textContent,
            tone: hAuth.elements["status-message"].getAttribute("data-tone"),
          };
          await hAuth.elements["refresh-btn"].dispatch("click");
          await hAuth.flush();
          await hAuth.elements["refresh-btn"].dispatch("click");
          await hAuth.flush();
          const clearedBy503 = {
            msg: hAuth.elements["status-message"].textContent,
            tone: hAuth.elements["status-message"].getAttribute("data-tone"),
            chipLabel: hAuth.elements["status-chip-label"].textContent,
          };
          // Save message survives subsequent 200 ON live check.
          hAuth.elements["origin-input"].value = "https://eyes.example.test";
          await hAuth.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hAuth.flush();
          const savedMsgPreserved = {
            msg: hAuth.elements["status-message"].textContent,
            tone: hAuth.elements["status-message"].getAttribute("data-tone"),
            chipLabel: hAuth.elements["status-chip-label"].textContent,
          };

          // 3. Kill controller reset on Save (confirming, stopped, and stopping).
          const killResetResults = {};

          // 3a. confirming -> Save -> idle
          const hKillConfirm = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hKillConfirm.flush();
          await hKillConfirm.elements["kill-btn"].dispatch("click");
          await hKillConfirm.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hKillConfirm.flush();
          killResetResults.fromConfirming = {
            btnText: hKillConfirm.elements["kill-btn"].textContent,
            btnState: hKillConfirm.elements["kill-btn"].getAttribute("data-state"),
            btnDisabled: hKillConfirm.elements["kill-btn"].disabled,
          };

          // 3b. stopped -> Save (even when daemon returns OFF) -> idle
          const hKillStopped = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: false, code: "HTTP_ERROR", status: 502, error: "Bad Gateway" },
            killResponse: { ok: true, status: 200 },
          });
          await hKillStopped.flush();
          await hKillStopped.elements["kill-btn"].dispatch("click");
          await hKillStopped.elements["kill-btn"].dispatch("click");
          await hKillStopped.flush();
          await hKillStopped.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hKillStopped.flush();
          killResetResults.fromStopped = {
            btnText: hKillStopped.elements["kill-btn"].textContent,
            btnState: hKillStopped.elements["kill-btn"].getAttribute("data-state"),
            btnDisabled: hKillStopped.elements["kill-btn"].disabled,
          };

          // 3c. stopping (deferred sendKill) -> Save -> late sendKill({ ok: true }) ignored
          let deferredKillCb = null;
          const hKillStopping = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.KILL_FUNNEL) {
                deferredKillCb = cb;
                return true;
              }
              return false;
            },
          });
          await hKillStopping.flush();
          await hKillStopping.elements["kill-btn"].dispatch("click");
          hKillStopping.elements["kill-btn"].dispatchNoWait("click");
          await hKillStopping.flush();
          await hKillStopping.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hKillStopping.flush();
          // Late sendKill resolves AFTER Save already reset the kill controller!
          deferredKillCb({ ok: true, status: 200 });
          await hKillStopping.flush();
          killResetResults.fromStoppingLateResolve = {
            btnText: hKillStopping.elements["kill-btn"].textContent,
            btnState: hKillStopping.elements["kill-btn"].getAttribute("data-state"),
            btnDisabled: hKillStopping.elements["kill-btn"].disabled,
            chipLabel: hKillStopping.elements["status-chip-label"].textContent,
            chipState: hKillStopping.elements["status-chip"].getAttribute("data-state"),
          };

          process.stdout.write(JSON.stringify({
            afterOpenOrphans,
            afterSaveOrphans,
            noSpuriousRemoveOnSave,
            afterClearAll,
            noSpuriousRemoveOnClear,
            authShown,
            clearedBy200,
            clearedBy502,
            clearedBy503,
            savedMsgPreserved,
            killResetResults,
          }));
        })();
        """
    )

    assert result["afterOpenOrphans"] == {
        "granted": ["https://active.example.test/*"],
        "removedCalls": [["https://orphan-a.example.test/*", "https://orphan-b.example.test/*"]],
    }
    assert result["afterSaveOrphans"] == {
        "granted": ["https://active.example.test/*"],
        "removedCalls": [
            ["https://orphan-a.example.test/*", "https://orphan-b.example.test/*"],
            ["https://orphan-c.example.test/*"],
        ],
    }
    assert result["noSpuriousRemoveOnSave"] is True
    assert result["afterClearAll"] == {
        "granted": [],
        "lastRemoved": [
            "https://active.example.test/*",
            "https://stray-orphan.example.test/*",
        ],
    }
    assert result["noSpuriousRemoveOnClear"] is True

    assert result["authShown"] == {"msg": "Kill token unauthorized.", "tone": "error"}
    assert result["clearedBy200"] == {"msg": "", "tone": None}
    assert result["clearedBy502"] == {"msg": "", "tone": None}
    assert result["clearedBy503"] == {"msg": "", "tone": None, "chipLabel": "Error 503"}
    assert result["savedMsgPreserved"] == {
        "msg": "Saved origin, kill token, and host permission.",
        "tone": "ok",
        "chipLabel": "ON",
    }

    assert result["killResetResults"]["fromConfirming"] == {
        "btnText": "Kill Switch",
        "btnState": "idle",
        "btnDisabled": False,
    }
    assert result["killResetResults"]["fromStopped"] == {
        "btnText": "Kill Switch",
        "btnState": "idle",
        "btnDisabled": False,
    }
    assert result["killResetResults"]["fromStoppingLateResolve"] == {
        "btnText": "Kill Switch",
        "btnState": "idle",
        "btnDisabled": False,
        "chipLabel": "ON",
        "chipState": "on",
    }


def test_popup_accessibility_escape_focus_and_storage_failure_guards() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          // 1. Escape preventDefault(): called during confirming, NOT called while idle.
          const hEsc = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hEsc.flush();
          const escIdlePrevented = hEsc.dispatchKeydown("Escape");
          await hEsc.elements["kill-btn"].dispatch("click");
          const escConfirmingPrevented = hEsc.dispatchKeydown("Escape");
          const escAfterBtnText = hEsc.elements["kill-btn"].textContent;

          // 2. Focus restoration on Save collapse (both granted and permission-denied since
          //    credentials were saved and inline Grant Host CTA takes over) vs NOT called
          //    when validation error keeps Settings open.
          const hFocusOk = createPopupHarness({
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hFocusOk.flush();
          hFocusOk.elements["origin-input"].value = "https://eyes.example.test";
          hFocusOk.elements["token-input"].value = "fixture-kill-token-value";
          await hFocusOk.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hFocusOk.flush();
          const focusOnCollapse = {
            settingsHidden: hFocusOk.elements["settings-panel"].hidden,
            focusCalls: hFocusOk.elements["settings-toggle"].focusCalls,
            grantHostHidden: hFocusOk.elements["grant-host-btn"].hidden,
          };

          const hFocusDenied = createPopupHarness({
            onPermRequest: async () => false,
          });
          await hFocusDenied.flush();
          hFocusDenied.elements["origin-input"].value = "https://eyes.example.test";
          hFocusDenied.elements["token-input"].value = "fixture-kill-token-value";
          await hFocusDenied.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hFocusDenied.flush();
          const focusOnDeny = {
            settingsHidden: hFocusDenied.elements["settings-panel"].hidden,
            focusCalls: hFocusDenied.elements["settings-toggle"].focusCalls,
            grantHostHidden: hFocusDenied.elements["grant-host-btn"].hidden,
          };

          const hFocusValidationErr = createPopupHarness({});
          await hFocusValidationErr.flush();
          hFocusValidationErr.elements["origin-input"].value = "http://remote.example.test";
          hFocusValidationErr.elements["token-input"].value = "fixture-kill-token-value";
          await hFocusValidationErr.elements["config-form"].dispatch("submit", {
            preventDefault() {},
          });
          await hFocusValidationErr.flush();
          const focusOnValidationErr = {
            settingsHidden: hFocusValidationErr.elements["settings-panel"].hidden,
            focusCalls: hFocusValidationErr.elements["settings-toggle"].focusCalls,
            grantHostHidden: hFocusValidationErr.elements["grant-host-btn"].hidden,
            msgHidden: hFocusValidationErr.elements["status-message"].hidden,
            tone: hFocusValidationErr.elements["status-message"].getAttribute("data-tone"),
          };

          // 3. Overlapping Save / Clear clicks while in flight: second click ignored,
          //    both buttons disabled during flight and re-enabled in finally.
          const saveGate = makeDeferred();
          let setCalls = 0;
          let removeCalls = 0;
          const hBusy = createPopupHarness({
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onStorageSet: async (obj, storageData) => {
              setCalls += 1;
              await saveGate.promise;
              Object.assign(storageData, obj);
            },
            onStorageRemove: async (keys, storageData) => {
              removeCalls += 1;
              for (const k of keys) delete storageData[k];
            },
          });
          await hBusy.flush();
          hBusy.elements["origin-input"].value = "https://eyes.example.test";
          hBusy.elements["token-input"].value = "fixture-kill-token-value";
          const firstSave = hBusy.elements["config-form"].dispatchNoWait("submit", {
            preventDefault() {},
          });
          await hBusy.flush();
          const duringFlight = {
            saveDisabled: hBusy.elements["save-btn"].disabled,
            clearDisabled: hBusy.elements["clear-btn"].disabled,
          };
          // Concurrent second Save and Clear while first Save is suspended must be ignored.
          await hBusy.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hBusy.elements["clear-btn"].dispatch("click");
          saveGate.resolve();
          await firstSave;
          await hBusy.flush();
          const afterFlight = {
            setCalls,
            removeCalls,
            saveDisabled: hBusy.elements["save-btn"].disabled,
            clearDisabled: hBusy.elements["clear-btn"].disabled,
          };

          // 4. chrome.storage.local.set failure shows error, skips permissions.request,
          //    does not mutate stored state, and re-enables buttons.
          const hSetFail = createPopupHarness({
            onStorageSet: async () => {
              throw new Error("Quota exceeded");
            },
          });
          await hSetFail.flush();
          hSetFail.elements["origin-input"].value = "https://eyes.example.test";
          hSetFail.elements["token-input"].value = "fixture-kill-token-value";
          await hSetFail.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hSetFail.flush();
          const storageSetFail = {
            events: hSetFail.events,
            msg: hSetFail.elements["status-message"].textContent,
            tone: hSetFail.elements["status-message"].getAttribute("data-tone"),
            tokenInputPreserved: hSetFail.elements["token-input"].value,
            saveDisabled: hSetFail.elements["save-btn"].disabled,
            clearDisabled: hSetFail.elements["clear-btn"].disabled,
          };

          // 5. chrome.storage.local.remove failure shows error, does not clear UI/permissions
          //    or claim Cleared, and re-enables buttons.
          const hRemoveFail = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onStorageRemove: async () => {
              throw new Error("Storage write locked");
            },
          });
          await hRemoveFail.flush();
          await hRemoveFail.elements["clear-btn"].dispatch("click");
          await hRemoveFail.flush();
          const storageRemoveFail = {
            events: hRemoveFail.events,
            msg: hRemoveFail.elements["status-message"].textContent,
            tone: hRemoveFail.elements["status-message"].getAttribute("data-tone"),
            originInputPreserved: hRemoveFail.elements["origin-input"].value,
            grantedPreserved: Array.from(hRemoveFail.grantedPerms),
            saveDisabled: hRemoveFail.elements["save-btn"].disabled,
            clearDisabled: hRemoveFail.elements["clear-btn"].disabled,
          };

          process.stdout.write(JSON.stringify({
            escIdlePrevented,
            escConfirmingPrevented,
            escAfterBtnText,
            focusOnCollapse,
            focusOnDeny,
            focusOnValidationErr,
            duringFlight,
            afterFlight,
            storageSetFail,
            storageRemoveFail,
          }));
        })();
        """
    )

    assert result["escIdlePrevented"] is False
    assert result["escConfirmingPrevented"] is True
    assert result["escAfterBtnText"] == "Kill Switch"

    assert result["focusOnCollapse"] == {
        "settingsHidden": True,
        "focusCalls": 1,
        "grantHostHidden": True,
    }
    assert result["focusOnDeny"] == {
        "settingsHidden": True,
        "focusCalls": 1,
        "grantHostHidden": False,
    }
    assert result["focusOnValidationErr"] == {
        "settingsHidden": False,
        "focusCalls": 0,
        "grantHostHidden": True,
        "msgHidden": False,
        "tone": "error",
    }

    assert result["duringFlight"] == {"saveDisabled": True, "clearDisabled": True}
    assert result["afterFlight"] == {
        "setCalls": 1,
        "removeCalls": 0,
        "saveDisabled": False,
        "clearDisabled": False,
    }

    assert result["storageSetFail"] == {
        "events": ["storage.set"],
        "msg": "Quota exceeded",
        "tone": "error",
        "tokenInputPreserved": "fixture-kill-token-value",
        "saveDisabled": False,
        "clearDisabled": False,
    }
    assert result["storageRemoveFail"] == {
        "events": ["storage.remove"],
        "msg": "Storage write locked",
        "tone": "error",
        "originInputPreserved": "https://eyes.example.test",
        "grantedPreserved": ["https://eyes.example.test/*"],
        "saveDisabled": False,
        "clearDisabled": False,
    }


def test_popup_save_releases_form_lock_and_restores_focus_before_live_probe() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          const liveCallbacks = [];
          const h = createPopupHarness({
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                liveCallbacks.push(cb);
                return true;
              }
              return false;
            },
          });
          await h.flush();

          h.elements["origin-input"].value = "https://eyes.example.test";
          h.elements["token-input"].value = "fixture-kill-token-value";
          const savePromise = h.elements["config-form"].dispatchNoWait("submit", {
            preventDefault() {},
          });
          await h.flush();

          const duringLiveProbe = {
            pendingLiveChecks: liveCallbacks.length,
            settingsHidden: h.elements["settings-panel"].hidden,
            ariaExpanded: h.elements["settings-toggle"].getAttribute("aria-expanded"),
            focusCalls: h.elements["settings-toggle"].focusCalls,
            saveDisabled: h.elements["save-btn"].disabled,
            clearDisabled: h.elements["clear-btn"].disabled,
            chipLabel: h.elements["status-chip-label"].textContent,
            chipState: h.elements["status-chip"].getAttribute("data-state"),
          };

          liveCallbacks[0]({ ok: true, active: true, repos: ["apex-eyes"], status: 200 });
          await savePromise;
          await h.flush();

          const afterLiveProbe = {
            settingsHidden: h.elements["settings-panel"].hidden,
            focusCalls: h.elements["settings-toggle"].focusCalls,
            saveDisabled: h.elements["save-btn"].disabled,
            clearDisabled: h.elements["clear-btn"].disabled,
            chipLabel: h.elements["status-chip-label"].textContent,
            chipState: h.elements["status-chip"].getAttribute("data-state"),
            repos: h.elements["repos-list"].children.map((c) => c.textContent),
          };

          process.stdout.write(JSON.stringify({ duringLiveProbe, afterLiveProbe }));
        })();
        """
    )

    assert result["duringLiveProbe"] == {
        "pendingLiveChecks": 1,
        "settingsHidden": True,
        "ariaExpanded": "false",
        "focusCalls": 1,
        "saveDisabled": False,
        "clearDisabled": False,
        "chipLabel": "Checking…",
        "chipState": "checking",
    }
    assert result["afterLiveProbe"] == {
        "settingsHidden": True,
        "focusCalls": 1,
        "saveDisabled": False,
        "clearDisabled": False,
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["apex-eyes"],
    }


def test_popup_revoke_host_permissions_skips_remove_when_getall_enumerates_empty() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          const ungrantedInitial = {
            apexEyesOrigin: "https://ungranted-old.example.test",
            apexEyesKillToken: "fixture-kill-token-value",
            apexEyesPermissionOrigin: "https://ungranted-old.example.test/*",
          };

          // 1. Save switching origins when getAll() returns { origins: [] } (new origin denied):
          //    must not invoke permissions.remove for the previously stored ungranted origin,
          //    must collapse Settings, restore focus to settings-toggle, and show grant-host-btn.
          const hSaveSwitchEmpty = createPopupHarness({
            initialStorage: ungrantedInitial,
            initialPermissions: [],
            onPermRequest: async () => false,
            onPermGetAll: async () => ({ origins: [] }),
          });
          await hSaveSwitchEmpty.flush();
          await hSaveSwitchEmpty.elements["settings-toggle"].dispatch("click");
          hSaveSwitchEmpty.elements["origin-input"].value = "https://new.example.test";
          await hSaveSwitchEmpty.elements["config-form"].dispatch("submit", {
            preventDefault() {},
          });
          await hSaveSwitchEmpty.flush();

          // 2. Save switching origins when new origin is granted and getAll() enumerates only it:
          //    must not invoke permissions.remove for the previously stored ungranted origin.
          const hSaveSwitchGranted = createPopupHarness({
            initialStorage: ungrantedInitial,
            initialPermissions: [],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hSaveSwitchGranted.flush();
          hSaveSwitchGranted.elements["origin-input"].value = "https://new.example.test";
          await hSaveSwitchGranted.elements["config-form"].dispatch("submit", {
            preventDefault() {},
          });
          await hSaveSwitchGranted.flush();

          // 3. Clear when storage held an ungranted origin and getAll() returns { origins: [] }:
          //    must not invoke permissions.remove.
          const hClearEmpty = createPopupHarness({
            initialStorage: ungrantedInitial,
            initialPermissions: [],
            onPermGetAll: async () => ({ origins: [] }),
          });
          await hClearEmpty.flush();
          await hClearEmpty.elements["clear-btn"].dispatch("click");
          await hClearEmpty.flush();

          // 4. Fallback still applies if chrome.permissions.getAll() throws.
          const hClearFallback = createPopupHarness({
            initialStorage: ungrantedInitial,
            initialPermissions: [],
            onPermGetAll: async () => {
              throw new Error("getAll unavailable");
            },
          });
          await hClearFallback.flush();
          await hClearFallback.elements["clear-btn"].dispatch("click");
          await hClearFallback.flush();

          process.stdout.write(JSON.stringify({
            saveSwitchEmpty: {
              removedCalls: hSaveSwitchEmpty.removedPermissionCalls,
              settingsHidden: hSaveSwitchEmpty.elements["settings-panel"].hidden,
              focusCalls: hSaveSwitchEmpty.elements["settings-toggle"].focusCalls,
              grantHostHidden: hSaveSwitchEmpty.elements["grant-host-btn"].hidden,
            },
            saveSwitchGranted: {
              removedCalls: hSaveSwitchGranted.removedPermissionCalls,
              granted: Array.from(hSaveSwitchGranted.grantedPerms),
            },
            clearEmpty: {
              removedCalls: hClearEmpty.removedPermissionCalls,
              storageKeys: Object.keys(hClearEmpty.storageData),
            },
            clearFallback: {
              removedCalls: hClearFallback.removedPermissionCalls,
            },
          }));
        })();
        """
    )

    assert result["saveSwitchEmpty"] == {
        "removedCalls": [],
        "settingsHidden": True,
        "focusCalls": 1,
        "grantHostHidden": False,
    }
    assert result["saveSwitchGranted"] == {
        "removedCalls": [],
        "granted": ["https://new.example.test/*"],
    }
    assert result["clearEmpty"] == {
        "removedCalls": [],
        "storageKeys": [],
    }
    assert result["clearFallback"] == {
        "removedCalls": [["https://ungranted-old.example.test/*"]],
    }


def test_popup_grant_host_cta_placeholder_calm_off_and_message_cleanup() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          const baseConfig = {
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
          };

          // 1. Calm "No active session." copy across every OFF path.
          const offCases = [
            { key: "inactive", resp: { ok: true, active: false, repos: [], status: 200 } },
            { key: "netErr", resp: { ok: false, code: "NETWORK_ERROR", error: "Unreachable" } },
            { key: "http502", resp: { ok: false, code: "HTTP_ERROR", status: 502, error: "502" } },
            { key: "http504", resp: { ok: false, code: "HTTP_ERROR", status: 504, error: "504" } },
          ];
          const offCopy = {};
          for (const item of offCases) {
            const h = createPopupHarness({ ...baseConfig, liveResponse: item.resp });
            await h.flush();
            offCopy[item.key] = {
              chipLabel: h.elements["status-chip-label"].textContent,
              chipState: h.elements["status-chip"].getAttribute("data-state"),
              emptyText: h.elements["repos-empty"].textContent,
              reposHidden: h.elements["repos-list"].hidden,
              msgHidden: h.elements["status-message"].hidden,
              msgText: h.elements["status-message"].textContent,
            };
          }

          // 2. Direct Grant Host Permission CTA: collapsed Settings on load, initial orphan
          //    reconciled on refreshStatus(), deny keeps CTA, grant enforces busy lock,
          //    revokes any newly-appearing orphan, hides CTA, and queries live status.
          let permOutcome = false;
          let permGate = null;
          let permRequests = [];
          const hGrant = createPopupHarness({
            initialStorage: baseConfig.initialStorage,
            initialPermissions: ["https://orphan.example.test/*"],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onPermRequest: async (req, grantedPerms) => {
              permRequests.push(Array.from(req.origins || []));
              if (permGate) {
                await permGate.promise;
              }
              if (permOutcome) {
                for (const o of req.origins || []) grantedPerms.add(o);
              }
              return permOutcome;
            },
          });
          await hGrant.flush();
          const grantInitial = {
            settingsHidden: hGrant.elements["settings-panel"].hidden,
            ariaExpanded: hGrant.elements["settings-toggle"].getAttribute("aria-expanded"),
            chipLabel: hGrant.elements["status-chip-label"].textContent,
            chipState: hGrant.elements["status-chip"].getAttribute("data-state"),
            grantHostHidden: hGrant.elements["grant-host-btn"].hidden,
            grantHostDisabled: hGrant.elements["grant-host-btn"].disabled,
            refreshDisabled: hGrant.elements["refresh-btn"].disabled,
            msgHidden: hGrant.elements["status-message"].hidden,
            tokenPlaceholder: hGrant.elements["token-input"].placeholder,
            liveCalls: hGrant.getLiveCalls(),
            grantedAfterOpen: Array.from(hGrant.grantedPerms),
            removedOnOpen: hGrant.removedPermissionCalls.map((c) => c.slice().sort()),
          };

          // 2a. Click Grant Host -> user denies -> Settings stays collapsed, CTA stays visible.
          await hGrant.elements["grant-host-btn"].dispatch("click");
          await hGrant.flush();
          const grantAfterDeny = {
            events: hGrant.events.slice(),
            permRequests: permRequests.slice(),
            settingsHidden: hGrant.elements["settings-panel"].hidden,
            grantHostHidden: hGrant.elements["grant-host-btn"].hidden,
            grantHostDisabled: hGrant.elements["grant-host-btn"].disabled,
            msg: hGrant.elements["status-message"].textContent,
            msgHidden: hGrant.elements["status-message"].hidden,
            tone: hGrant.elements["status-message"].getAttribute("data-tone"),
          };

          // 2b. Click Grant Host -> user grants with deferred promise to check busy lock,
          //     duplicate-click suppression, orphan revocation, and live status refresh.
          hGrant.grantedPerms.add("https://orphan-2.example.test/*");
          permOutcome = true;
          permGate = makeDeferred();
          const grantClickPromise = hGrant.elements["grant-host-btn"].dispatchNoWait("click");
          await hGrant.flush();
          const grantDuringFlight = {
            grantHostDisabled: hGrant.elements["grant-host-btn"].disabled,
            saveDisabled: hGrant.elements["save-btn"].disabled,
            clearDisabled: hGrant.elements["clear-btn"].disabled,
          };
          // Concurrent second click while request is in flight must be ignored.
          await hGrant.elements["grant-host-btn"].dispatch("click");
          permGate.resolve();
          await grantClickPromise;
          await hGrant.flush();
          const grantAfterAllow = {
            permRequestCount: permRequests.length,
            granted: Array.from(hGrant.grantedPerms).sort(),
            removedCalls: hGrant.removedPermissionCalls.map((c) => c.slice().sort()),
            settingsHidden: hGrant.elements["settings-panel"].hidden,
            grantHostHidden: hGrant.elements["grant-host-btn"].hidden,
            grantHostDisabled: hGrant.elements["grant-host-btn"].disabled,
            saveDisabled: hGrant.elements["save-btn"].disabled,
            clearDisabled: hGrant.elements["clear-btn"].disabled,
            chipLabel: hGrant.elements["status-chip-label"].textContent,
            chipState: hGrant.elements["status-chip"].getAttribute("data-state"),
            repos: hGrant.elements["repos-list"].children.map((c) => c.textContent),
            msg: hGrant.elements["status-message"].textContent,
            msgHidden: hGrant.elements["status-message"].hidden,
            tone: hGrant.elements["status-message"].getAttribute("data-tone"),
          };

          // 2c. Live status PERMISSION_DENIED keeps Settings collapsed and reveals Grant Host CTA.
          const hLivePermDenied = createPopupHarness({
            ...baseConfig,
            liveResponse: {
              ok: false,
              code: "PERMISSION_DENIED",
              error: "Host permission revoked.",
            },
          });
          await hLivePermDenied.flush();
          const livePermDenied = {
            settingsHidden: hLivePermDenied.elements["settings-panel"].hidden,
            grantHostHidden: hLivePermDenied.elements["grant-host-btn"].hidden,
            chipLabel: hLivePermDenied.elements["status-chip-label"].textContent,
            chipState: hLivePermDenied.elements["status-chip"].getAttribute("data-state"),
            refreshDisabled: hLivePermDenied.elements["refresh-btn"].disabled,
          };

          // 3. Saved-token placeholder toggles cleanly across unconfigured -> Save -> Clear.
          const hPlaceholder = createPopupHarness({
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hPlaceholder.flush();
          const placeholderInitial = hPlaceholder.elements["token-input"].placeholder;
          hPlaceholder.elements["origin-input"].value = "https://eyes.example.test";
          hPlaceholder.elements["token-input"].value = "fixture-kill-token-value";
          await hPlaceholder.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await hPlaceholder.flush();
          const placeholderAfterSave = hPlaceholder.elements["token-input"].placeholder;
          await hPlaceholder.elements["clear-btn"].dispatch("click");
          await hPlaceholder.flush();
          const placeholderAfterClear = hPlaceholder.elements["token-input"].placeholder;

          // 4. Direct stopped -> Refresh ON clears stale stopped message and collapses it.
          let stoppedRefreshStep = 0;
          const hStoppedRefresh = createPopupHarness({
            ...baseConfig,
            killResponse: { ok: true, status: 200 },
            liveResponse: () => {
              stoppedRefreshStep += 1;
              if (stoppedRefreshStep === 1) {
                return { ok: true, active: true, repos: ["apex-eyes"], status: 200 };
              }
              return { ok: true, active: true, repos: ["restarted-repo"], status: 200 };
            },
          });
          await hStoppedRefresh.flush();
          const initialMsgCollapsed = {
            hidden: hStoppedRefresh.elements["status-message"].hidden,
            text: hStoppedRefresh.elements["status-message"].textContent,
            tone: hStoppedRefresh.elements["status-message"].getAttribute("data-tone"),
          };
          await hStoppedRefresh.elements["kill-btn"].dispatch("click");
          await hStoppedRefresh.elements["kill-btn"].dispatch("click");
          await hStoppedRefresh.flush();
          const afterKill = {
            chipLabel: hStoppedRefresh.elements["status-chip-label"].textContent,
            emptyText: hStoppedRefresh.elements["repos-empty"].textContent,
            btnText: hStoppedRefresh.elements["kill-btn"].textContent,
            msgHidden: hStoppedRefresh.elements["status-message"].hidden,
            msgText: hStoppedRefresh.elements["status-message"].textContent,
            msgTone: hStoppedRefresh.elements["status-message"].getAttribute("data-tone"),
          };
          await hStoppedRefresh.elements["refresh-btn"].dispatch("click");
          await hStoppedRefresh.flush();
          const afterDirectRefresh = {
            chipLabel: hStoppedRefresh.elements["status-chip-label"].textContent,
            repos: hStoppedRefresh.elements["repos-list"].children.map((c) => c.textContent),
            btnText: hStoppedRefresh.elements["kill-btn"].textContent,
            btnDisabled: hStoppedRefresh.elements["kill-btn"].disabled,
            msgHidden: hStoppedRefresh.elements["status-message"].hidden,
            msgText: hStoppedRefresh.elements["status-message"].textContent,
            msgTone: hStoppedRefresh.elements["status-message"].getAttribute("data-tone"),
          };

          process.stdout.write(JSON.stringify({
            offCopy,
            grantInitial,
            grantAfterDeny,
            grantDuringFlight,
            grantAfterAllow,
            livePermDenied,
            placeholderInitial,
            placeholderAfterSave,
            placeholderAfterClear,
            initialMsgCollapsed,
            afterKill,
            afterDirectRefresh,
          }));
        })();
        """
    )

    for key in ("inactive", "netErr", "http502", "http504"):
        assert result["offCopy"][key] == {
            "chipLabel": "OFF",
            "chipState": "off",
            "emptyText": "No active session.",
            "reposHidden": True,
            "msgHidden": False,
            "msgText": "",
        }

    assert result["grantInitial"] == {
        "settingsHidden": True,
        "ariaExpanded": "false",
        "chipLabel": "Grant host",
        "chipState": "setup",
        "grantHostHidden": False,
        "grantHostDisabled": False,
        "refreshDisabled": True,
        "msgHidden": False,
        "tokenPlaceholder": "Saved — leave blank to keep",
        "liveCalls": 0,
        "grantedAfterOpen": [],
        "removedOnOpen": [["https://orphan.example.test/*"]],
    }
    assert result["grantAfterDeny"] == {
        "events": ["permissions.remove", "permissions.request"],
        "permRequests": [["https://eyes.example.test/*"]],
        "settingsHidden": True,
        "grantHostHidden": False,
        "grantHostDisabled": False,
        "msg": "Host permission was denied for https://eyes.example.test/*.",
        "msgHidden": False,
        "tone": "error",
    }
    assert result["grantDuringFlight"] == {
        "grantHostDisabled": True,
        "saveDisabled": True,
        "clearDisabled": True,
    }
    assert result["grantAfterAllow"] == {
        "permRequestCount": 2,
        "granted": ["https://eyes.example.test/*"],
        "removedCalls": [
            ["https://orphan.example.test/*"],
            ["https://orphan-2.example.test/*"],
        ],
        "settingsHidden": True,
        "grantHostHidden": True,
        "grantHostDisabled": False,
        "saveDisabled": False,
        "clearDisabled": False,
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["apex-eyes"],
        "msg": "Host permission granted.",
        "msgHidden": False,
        "tone": "ok",
    }
    assert result["livePermDenied"] == {
        "settingsHidden": True,
        "grantHostHidden": False,
        "chipLabel": "Grant host",
        "chipState": "setup",
        "refreshDisabled": True,
    }

    assert result["placeholderInitial"] == "Paste kill-only token"
    assert result["placeholderAfterSave"] == "Saved — leave blank to keep"
    assert result["placeholderAfterClear"] == "Paste kill-only token"

    assert result["initialMsgCollapsed"] == {
        "hidden": False,
        "text": "",
        "tone": None,
    }
    assert result["afterKill"] == {
        "chipLabel": "OFF",
        "emptyText": "No active session.",
        "btnText": "Stopped",
        "msgHidden": False,
        "msgText": "apex-eyes daemon and Tailscale Funnel stopped.",
        "msgTone": "ok",
    }
    assert result["afterDirectRefresh"] == {
        "chipLabel": "ON",
        "repos": ["restarted-repo"],
        "btnText": "Kill Switch",
        "btnDisabled": False,
        "msgHidden": False,
        "msgText": "",
        "msgTone": None,
    }


def test_popup_unit22_error_honesty_partial_clear_reconciliation_and_focus() -> None:
    result = _run_node_json(
        _POPUP_HARNESS_JS
        + """
        (async () => {
          const baseConfig = {
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
          };

          // 1. TIMEOUT_ERROR and INTERNAL_ERROR render honest error states (NOT OFF),
          //    while NETWORK_ERROR, 502, and 504 remain OFF.
          const hTimeout = createPopupHarness({
            ...baseConfig,
            liveResponse: {
              ok: false,
              code: "TIMEOUT_ERROR",
              error: "Status request timed out.",
            },
          });
          await hTimeout.flush();

          const hInternal = createPopupHarness({
            ...baseConfig,
            liveResponse: {
              ok: false,
              code: "INTERNAL_ERROR",
              error: "Failed to read extension configuration.",
            },
          });
          await hInternal.flush();

          // 2. chrome.runtime.lastError on CHECK_DAEMON_STATUS renders Error (NOT OFF),
          //    and on KILL_FUNNEL maps to Error (NOT Unreachable).
          const hLastErr = createPopupHarness({
            ...baseConfig,
            onSendMessage(payload, cb, { shared, chrome }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                chrome.runtime.lastError = { message: "Receiving end does not exist." };
                cb(undefined);
                chrome.runtime.lastError = null;
                return true;
              }
              if (payload.type === shared.MSG.KILL_FUNNEL) {
                chrome.runtime.lastError = { message: "Service worker terminated." };
                cb(undefined);
                chrome.runtime.lastError = null;
                return true;
              }
              return false;
            },
          });
          await hLastErr.flush();
          const lastErrLive = {
            chipLabel: hLastErr.elements["status-chip-label"].textContent,
            chipState: hLastErr.elements["status-chip"].getAttribute("data-state"),
            emptyText: hLastErr.elements["repos-empty"].textContent,
          };
          await hLastErr.elements["kill-btn"].dispatch("click");
          await hLastErr.elements["kill-btn"].dispatch("click");
          await hLastErr.flush();
          const lastErrKill = {
            btnText: hLastErr.elements["kill-btn"].textContent,
            btnState: hLastErr.elements["kill-btn"].getAttribute("data-state"),
            msg: hLastErr.elements["status-message"].textContent,
            tone: hLastErr.elements["status-message"].getAttribute("data-tone"),
          };

          // 3. Empty response from service worker renders Error (NOT OFF).
          const hEmptyResp = createPopupHarness({
            ...baseConfig,
            onSendMessage(payload, cb, { shared }) {
              if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                cb(undefined);
                return true;
              }
              return false;
            },
          });
          await hEmptyResp.flush();

          // 4. Clear with failed host-permission revocation reports partial cleanup honestly,
          //    does NOT retry revocation in refreshStatus, and focuses #origin-input.
          const hClearSingleFail = createPopupHarness({
            ...baseConfig,
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onPermRemove: async () => false,
          });
          await hClearSingleFail.flush();
          await hClearSingleFail.elements["clear-btn"].dispatch("click");
          await hClearSingleFail.flush();
          const clearSingleFail = {
            removedCalls: hClearSingleFail.removedPermissionCalls,
            msg: hClearSingleFail.elements["status-message"].textContent,
            tone: hClearSingleFail.elements["status-message"].getAttribute("data-tone"),
            msgHidden: hClearSingleFail.elements["status-message"].hidden,
            settingsHidden: hClearSingleFail.elements["settings-panel"].hidden,
            originFocusCalls: hClearSingleFail.elements["origin-input"].focusCalls,
            activeId: hClearSingleFail.document.activeElement
              ? hClearSingleFail.document.activeElement.id
              : null,
          };

          // 4b. Clear with multiple origins where batch returns false falls back per-origin
          //     and reports only the origin that failed to revoke.
          const hClearPartialMulti = createPopupHarness({
            ...baseConfig,
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onPermRemove: async (req, grantedPerms) => {
              if (req.origins.length > 1) return false;
              if (req.origins[0] === "https://eyes.example.test/*") {
                grantedPerms.delete(req.origins[0]);
                return true;
              }
              return false;
            },
          });
          await hClearPartialMulti.flush();
          hClearPartialMulti.grantedPerms.add("https://stuck.example.test/*");
          await hClearPartialMulti.elements["clear-btn"].dispatch("click");
          await hClearPartialMulti.flush();
          const clearPartialMulti = {
            remainingGranted: Array.from(hClearPartialMulti.grantedPerms),
            msg: hClearPartialMulti.elements["status-message"].textContent,
            tone: hClearPartialMulti.elements["status-message"].getAttribute("data-tone"),
            originFocusCalls: hClearPartialMulti.elements["origin-input"].focusCalls,
            activeId: hClearPartialMulti.document.activeElement
              ? hClearPartialMulti.document.activeElement.id
              : null,
          };

          // 4c. Successful Clear focuses #origin-input and shows ok message.
          const hClearOk = createPopupHarness({
            ...baseConfig,
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hClearOk.flush();
          await hClearOk.elements["clear-btn"].dispatch("click");
          await hClearOk.flush();
          const clearOk = {
            msg: hClearOk.elements["status-message"].textContent,
            tone: hClearOk.elements["status-message"].getAttribute("data-tone"),
            originFocusCalls: hClearOk.elements["origin-input"].focusCalls,
            activeId: hClearOk.document.activeElement
              ? hClearOk.document.activeElement.id
              : null,
          };

          // 5. Focus restoration when #grant-host-btn hides:
          //    5a. Focused #grant-host-btn clicked and granted -> focuses #settings-toggle ONCE.
          const hGrantFocus = createPopupHarness({
            initialStorage: baseConfig.initialStorage,
            initialPermissions: [],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
          });
          await hGrantFocus.flush();
          hGrantFocus.elements["grant-host-btn"].focus();
          await hGrantFocus.elements["grant-host-btn"].dispatch("click");
          await hGrantFocus.flush();
          const grantFocusClicked = {
            grantHostHidden: hGrantFocus.elements["grant-host-btn"].hidden,
            toggleFocusCalls: hGrantFocus.elements["settings-toggle"].focusCalls,
            activeId: hGrantFocus.document.activeElement
              ? hGrantFocus.document.activeElement.id
              : null,
          };

          //    5b. Native dialog clears focus (activeElement = null) before grant resolves ->
          //        refreshStatus({ focusToggleOnCollapse: true }) still restores focus ONCE.
          const hGrantBlurred = createPopupHarness({
            initialStorage: baseConfig.initialStorage,
            initialPermissions: [],
            liveResponse: { ok: true, active: true, repos: ["apex-eyes"], status: 200 },
            onPermRequest: async (req, grantedPerms) => {
              hGrantBlurred.document.activeElement = null;
              for (const o of req.origins || []) grantedPerms.add(o);
              return true;
            },
          });
          await hGrantBlurred.flush();
          hGrantBlurred.elements["grant-host-btn"].focus();
          await hGrantBlurred.elements["grant-host-btn"].dispatch("click");
          await hGrantBlurred.flush();
          const grantFocusBlurred = {
            grantHostHidden: hGrantBlurred.elements["grant-host-btn"].hidden,
            toggleFocusCalls: hGrantBlurred.elements["settings-toggle"].focusCalls,
            activeId: hGrantBlurred.document.activeElement
              ? hGrantBlurred.document.activeElement.id
              : null,
          };

          //    5c. #grant-host-btn is focused and hidden by a non-grant live status transition ->
          //        setGrantHostVisible(false) moves focus to #settings-toggle.
          let step = 0;
          const hGrantHideViaLive = createPopupHarness({
            ...baseConfig,
            liveResponse: () => {
              step += 1;
              if (step === 1) {
                return { ok: false, code: "PERMISSION_DENIED", error: "Permission missing." };
              }
              return { ok: true, active: true, repos: ["apex-eyes"], status: 200 };
            },
          });
          await hGrantHideViaLive.flush();
          hGrantHideViaLive.elements["grant-host-btn"].focus();
          // Trigger Clear while grantHostBtn is focused: setGrantHostVisible(false)
          // restores focus to settingsToggle before Clear focuses originInput.
          await hGrantHideViaLive.elements["clear-btn"].dispatch("click");
          await hGrantHideViaLive.flush();
          // Clear focuses origin-input after hiding grantHostBtn.
          const clearAfterFocusedGrant = {
            grantHostHidden: hGrantHideViaLive.elements["grant-host-btn"].hidden,
            toggleFocusCalls: hGrantHideViaLive.elements["settings-toggle"].focusCalls,
            activeId: hGrantHideViaLive.document.activeElement
              ? hGrantHideViaLive.document.activeElement.id
              : null,
          };

          process.stdout.write(JSON.stringify({
            timeoutLive: {
              chipLabel: hTimeout.elements["status-chip-label"].textContent,
              chipState: hTimeout.elements["status-chip"].getAttribute("data-state"),
              emptyText: hTimeout.elements["repos-empty"].textContent,
            },
            internalLive: {
              chipLabel: hInternal.elements["status-chip-label"].textContent,
              chipState: hInternal.elements["status-chip"].getAttribute("data-state"),
              emptyText: hInternal.elements["repos-empty"].textContent,
            },
            lastErrLive,
            lastErrKill,
            emptyRespLive: {
              chipLabel: hEmptyResp.elements["status-chip-label"].textContent,
              chipState: hEmptyResp.elements["status-chip"].getAttribute("data-state"),
              emptyText: hEmptyResp.elements["repos-empty"].textContent,
            },
            clearSingleFail,
            clearPartialMulti,
            clearOk,
            grantFocusClicked,
            grantFocusBlurred,
            clearAfterFocusedGrant,
          }));
        })();
        """
    )

    assert result["timeoutLive"] == {
        "chipLabel": "Timed out",
        "chipState": "error",
        "emptyText": "Status request timed out.",
    }
    assert result["internalLive"] == {
        "chipLabel": "Error",
        "chipState": "error",
        "emptyText": "Failed to read extension configuration.",
    }
    assert result["lastErrLive"] == {
        "chipLabel": "Error",
        "chipState": "error",
        "emptyText": "Receiving end does not exist.",
    }
    assert result["lastErrKill"] == {
        "btnText": "Error",
        "btnState": "error",
        "msg": "Service worker terminated.",
        "tone": "error",
    }
    assert result["emptyRespLive"] == {
        "chipLabel": "Error",
        "chipState": "error",
        "emptyText": "Empty response from service worker.",
    }

    assert result["clearSingleFail"]["removedCalls"] == [["https://eyes.example.test/*"]]
    assert "could not revoke host permission" in result["clearSingleFail"]["msg"]
    assert "https://eyes.example.test/*" in result["clearSingleFail"]["msg"]
    assert result["clearSingleFail"]["tone"] == "error"
    assert result["clearSingleFail"]["msgHidden"] is False
    assert result["clearSingleFail"]["settingsHidden"] is False
    assert result["clearSingleFail"]["originFocusCalls"] == 1
    assert result["clearSingleFail"]["activeId"] == "origin-input"

    assert result["clearPartialMulti"]["remainingGranted"] == ["https://stuck.example.test/*"]
    assert "https://stuck.example.test/*" in result["clearPartialMulti"]["msg"]
    assert "https://eyes.example.test/*" not in result["clearPartialMulti"]["msg"]
    assert result["clearPartialMulti"]["tone"] == "error"
    assert result["clearPartialMulti"]["originFocusCalls"] == 1
    assert result["clearPartialMulti"]["activeId"] == "origin-input"

    assert result["clearOk"] == {
        "msg": "Cleared stored origin, kill token, and host permission.",
        "tone": "ok",
        "originFocusCalls": 1,
        "activeId": "origin-input",
    }

    assert result["grantFocusClicked"] == {
        "grantHostHidden": True,
        "toggleFocusCalls": 1,
        "activeId": "settings-toggle",
    }
    assert result["grantFocusBlurred"] == {
        "grantHostHidden": True,
        "toggleFocusCalls": 1,
        "activeId": "settings-toggle",
    }
    assert result["clearAfterFocusedGrant"] == {
        "grantHostHidden": True,
        "toggleFocusCalls": 1,
        "activeId": "origin-input",
    }
