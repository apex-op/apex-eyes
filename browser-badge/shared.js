(function initApexEyesShared(globalScope) {
  "use strict";

  // Hard caps grounded in SPEC.md & browser resource safety:
  // - CONFIRM_WINDOW_MS: two-click kill confirmation window (SPEC.md §1/§2).
  // - STATUS_TIMEOUT_MS: bounded outbound GET /status timeout.
  // - SHUTDOWN_TIMEOUT_MS: bounded outbound POST /shutdown timeout.
  // - ERROR_RESET_MS: transient error banner duration before returning to Kill Switch.
  // - MAX_KILL_TOKEN_LENGTH / MAX_SLUG_LENGTH: bounded header/slug lengths matching server rules.
  const CONFIRM_WINDOW_MS = 3000;
  const STATUS_TIMEOUT_MS = 5000;
  const SHUTDOWN_TIMEOUT_MS = 8000;
  const ERROR_RESET_MS = 4000;
  const MAX_KILL_TOKEN_LENGTH = 512;
  const MAX_SLUG_LENGTH = 128;

  const STORAGE_KEYS = Object.freeze({
    ORIGIN: "apexEyesOrigin",
    KILL_TOKEN: "apexEyesKillToken",
    PERMISSION_ORIGIN: "apexEyesPermissionOrigin",
  });

  const MSG = Object.freeze({
    GET_STATUS: "APEX_EYES_GET_STATUS",
    CHECK_DAEMON_STATUS: "APEX_EYES_CHECK_DAEMON_STATUS",
    KILL_FUNNEL: "APEX_EYES_KILL_FUNNEL",
  });

  const KILL_ERROR_CODES = Object.freeze({
    NOT_CONFIGURED: "NOT_CONFIGURED",
    PERMISSION_DENIED: "PERMISSION_DENIED",
    AUTH_ERROR: "AUTH_ERROR",
    HTTP_ERROR: "HTTP_ERROR",
    NETWORK_ERROR: "NETWORK_ERROR",
    TIMEOUT_ERROR: "TIMEOUT_ERROR",
    INTERNAL_ERROR: "INTERNAL_ERROR",
    UNAUTHORIZED_SENDER: "UNAUTHORIZED_SENDER",
  });

  const REPO_SLUG_RE = /^[A-Za-z0-9._-]{1,128}$/;
  const KILL_TOKEN_RE = /^[\x21-\x7e]{1,512}$/;
  const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
  const HOSTNAME_RE =
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

  function isValidRepoSlug(value) {
    if (typeof value !== "string") {
      return false;
    }
    if (value.length === 0 || value.length > MAX_SLUG_LENGTH) {
      return false;
    }
    if (value === "." || value === "..") {
      return false;
    }
    return REPO_SLUG_RE.test(value);
  }

  function validateOrigin(raw) {
    if (typeof raw !== "string") {
      return { ok: false, error: "Origin must be a non-empty URL." };
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      return { ok: false, error: "Origin is required." };
    }
    if (/[\s\x00-\x1f\x7f]/.test(trimmed)) {
      return { ok: false, error: "Origin must not contain spaces or control characters." };
    }
    if (trimmed.includes("?") || trimmed.includes("#")) {
      return { ok: false, error: "Origin must not include a query string or fragment." };
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      return { ok: false, error: "Origin must be a valid https:// or loopback http:// URL." };
    }

    if (parsed.username || parsed.password) {
      return { ok: false, error: "Origin must not include embedded credentials." };
    }
    if (parsed.pathname !== "/") {
      return { ok: false, error: "Origin must not include a URL path (use scheme and host only)." };
    }

    const protocol = parsed.protocol.toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    if (!hostname || hostname.length > 253 || !HOSTNAME_RE.test(hostname)) {
      return { ok: false, error: "Origin hostname is invalid." };
    }

    if (protocol === "http:") {
      if (!LOOPBACK_HOSTS.has(hostname)) {
        return {
          ok: false,
          error: "Plain HTTP is only permitted for 127.0.0.1 or localhost.",
        };
      }
    } else if (protocol !== "https:") {
      return {
        ok: false,
        error: "Origin must use https:// (or http:// for localhost/127.0.0.1).",
      };
    }

    return {
      ok: true,
      origin: parsed.origin,
      hostname,
      // Chromium MV3 host match patterns omit explicit ports and match all ports on the host.
      permissionPattern: `${protocol}//${hostname}/*`,
    };
  }

  function validateKillToken(raw) {
    if (typeof raw !== "string" || raw.length === 0) {
      return { ok: false, error: "Kill token is required." };
    }
    if (raw.length > MAX_KILL_TOKEN_LENGTH) {
      return {
        ok: false,
        error: `Kill token exceeds maximum length of ${MAX_KILL_TOKEN_LENGTH} characters.`,
      };
    }
    if (!KILL_TOKEN_RE.test(raw)) {
      return {
        ok: false,
        error: "Kill token must contain visible ASCII characters with no whitespace.",
      };
    }
    return { ok: true, token: raw };
  }

  function mapKillFailureStatus(response) {
    const code = response && typeof response.code === "string" ? response.code : "";
    const status = response && typeof response.status === "number" ? response.status : null;
    const detail =
      response && typeof response.error === "string" && response.error.trim().length > 0
        ? response.error.trim()
        : "";

    switch (code) {
      case KILL_ERROR_CODES.NOT_CONFIGURED:
        return {
          label: "Setup needed",
          detail: detail || "Configure origin and kill token in Settings.",
        };
      case KILL_ERROR_CODES.PERMISSION_DENIED:
        return {
          label: "Grant host",
          detail: detail || "Open Settings and click Save to grant origin permission.",
        };
      case KILL_ERROR_CODES.AUTH_ERROR:
        return {
          label: "Auth error",
          detail: detail || "Kill token rejected (401/403). Issue a valid kill-only token.",
        };
      case KILL_ERROR_CODES.HTTP_ERROR:
        return {
          label: status ? `Error ${status}` : "HTTP error",
          detail: detail || `Shutdown endpoint returned HTTP ${status || "error"}.`,
        };
      case KILL_ERROR_CODES.NETWORK_ERROR:
        return {
          label: "Unreachable",
          detail: detail || "Could not reach configured apex-eyes origin.",
        };
      case KILL_ERROR_CODES.TIMEOUT_ERROR:
        return {
          label: "Timed out",
          detail: detail || "Request to apex-eyes timed out.",
        };
      case KILL_ERROR_CODES.INTERNAL_ERROR:
        return {
          label: "Error",
          detail: detail || "Extension internal error while contacting apex-eyes.",
        };
      default:
        return {
          label: "Error",
          detail: detail || "Unexpected failure contacting apex-eyes.",
        };
    }
  }

  function createKillSwitchController(options) {
    const opts = options && typeof options === "object" ? options : {};
    const sendKill = opts.sendKill;
    const confirmWindowMs =
      Number.isInteger(opts.confirmWindowMs) && opts.confirmWindowMs > 0
        ? opts.confirmWindowMs
        : CONFIRM_WINDOW_MS;
    const errorResetMs =
      Number.isInteger(opts.errorResetMs) && opts.errorResetMs > 0
        ? opts.errorResetMs
        : ERROR_RESET_MS;
    const setTimer = typeof opts.setTimer === "function" ? opts.setTimer : setTimeout;
    const clearTimer = typeof opts.clearTimer === "function" ? opts.clearTimer : clearTimeout;
    const onStateChange = typeof opts.onStateChange === "function" ? opts.onStateChange : null;
    const onGlobalStopped =
      typeof opts.onGlobalStopped === "function" ? opts.onGlobalStopped : null;

    let state = Object.freeze({
      status: "idle",
      label: "Kill Switch",
      detail: "Click twice within 3s to stop apex-eyes and Tailscale Funnel.",
    });
    let confirmTimerId = null;
    let errorTimerId = null;
    let runId = 0;

    function clearAllTimers() {
      if (confirmTimerId !== null) {
        clearTimer(confirmTimerId);
        confirmTimerId = null;
      }
      if (errorTimerId !== null) {
        clearTimer(errorTimerId);
        errorTimerId = null;
      }
    }

    function setState(next) {
      state = Object.freeze({ ...next });
      if (onStateChange) {
        onStateChange(state);
      }
      return state;
    }

    function resetToIdle() {
      runId += 1;
      clearAllTimers();
      return setState({
        status: "idle",
        label: "Kill Switch",
        detail: "Click twice within 3s to stop apex-eyes and Tailscale Funnel.",
      });
    }

    function cancel() {
      if (state.status === "confirming") {
        return resetToIdle();
      }
      return state;
    }

    function markStopped() {
      runId += 1;
      clearAllTimers();
      return setState({
        status: "stopped",
        label: "Stopped",
        detail: "apex-eyes daemon and Tailscale Funnel stopped.",
      });
    }

    async function handleClick() {
      if (state.status === "stopping" || state.status === "stopped") {
        return state;
      }
      if (state.status === "idle" || state.status === "error") {
        runId += 1;
        clearAllTimers();
        setState({
          status: "confirming",
          label: "Confirm Kill?",
          detail: "Click again within 3s to stop apex-eyes and Tailscale Funnel (Esc to cancel).",
        });
        confirmTimerId = setTimer(() => {
          confirmTimerId = null;
          if (state.status === "confirming") {
            resetToIdle();
          }
        }, confirmWindowMs);
        return state;
      }

      // Click 2 within confirmation window -> send kill command to service worker.
      const currentRunId = ++runId;
      clearAllTimers();
      setState({
        status: "stopping",
        label: "Stopping…",
        detail: "Sending shutdown request to apex-eyes.",
      });

      let response;
      try {
        response = await sendKill();
      } catch (_err) {
        if (currentRunId !== runId) {
          return state;
        }
        response = {
          ok: false,
          code: KILL_ERROR_CODES.INTERNAL_ERROR,
          error: "Could not communicate with extension service worker.",
        };
      }

      if (currentRunId !== runId) {
        return state;
      }

      if (response && response.ok === true) {
        markStopped();
        if (onGlobalStopped) {
          onGlobalStopped();
        }
        return state;
      }

      const mapped = mapKillFailureStatus(response);
      setState({
        status: "error",
        label: mapped.label,
        detail: mapped.detail,
      });
      errorTimerId = setTimer(() => {
        errorTimerId = null;
        if (state.status === "error") {
          resetToIdle();
        }
      }, errorResetMs);
      return state;
    }

    function destroy() {
      runId += 1;
      clearAllTimers();
    }

    return {
      getState() {
        return state;
      },
      handleClick,
      cancel,
      markStopped,
      resetToIdle,
      destroy,
    };
  }

  const exported = Object.freeze({
    CONFIRM_WINDOW_MS,
    STATUS_TIMEOUT_MS,
    SHUTDOWN_TIMEOUT_MS,
    ERROR_RESET_MS,
    MAX_KILL_TOKEN_LENGTH,
    MAX_SLUG_LENGTH,
    STORAGE_KEYS,
    MSG,
    KILL_ERROR_CODES,
    isValidRepoSlug,
    validateOrigin,
    validateKillToken,
    mapKillFailureStatus,
    createKillSwitchController,
  });

  if (globalScope && typeof globalScope === "object") {
    globalScope.ApexEyesShared = exported;
  }
  if (typeof module === "object" && module && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
