(function initApexEyesShared(globalScope) {
  "use strict";

  // Hard caps grounded in SPEC.md & browser resource safety:
  // - CONFIRM_WINDOW_MS: two-click kill confirmation window (SPEC.md §1/§2).
  // - SHUTDOWN_TIMEOUT_MS: bounded outbound POST /shutdown timeout.
  // - ERROR_RESET_MS: transient error banner duration before returning to Off.
  // - THREAD_REPO_MAX_ENTRIES: LRU cap preventing unbounded localStorage growth per origin.
  // - MAX_KILL_TOKEN_LENGTH / MAX_SLUG_LENGTH: bounded header/slug lengths matching server rules.
  const CONFIRM_WINDOW_MS = 3000;
  const SHUTDOWN_TIMEOUT_MS = 8000;
  const ERROR_RESET_MS = 4000;
  const THREAD_REPO_STORAGE_KEY = "apexEyes.threadRepoMap.v1";
  const THREAD_REPO_MAX_ENTRIES = 200;
  const MAX_KILL_TOKEN_LENGTH = 512;
  const MAX_SLUG_LENGTH = 128;

  const STORAGE_KEYS = Object.freeze({
    ORIGIN: "apexEyesOrigin",
    KILL_TOKEN: "apexEyesKillToken",
    PERMISSION_ORIGIN: "apexEyesPermissionOrigin",
  });

  const MSG = Object.freeze({
    KILL_FUNNEL: "APEX_EYES_KILL_FUNNEL",
    GET_STATUS: "APEX_EYES_GET_STATUS",
  });

  const KILL_ERROR_CODES = Object.freeze({
    NOT_CONFIGURED: "NOT_CONFIGURED",
    PERMISSION_DENIED: "PERMISSION_DENIED",
    AUTH_ERROR: "AUTH_ERROR",
    HTTP_ERROR: "HTTP_ERROR",
    NETWORK_ERROR: "NETWORK_ERROR",
    UNAUTHORIZED_SENDER: "UNAUTHORIZED_SENDER",
  });

  const REPO_SLUG_RE = /^[A-Za-z0-9._-]{1,128}$/;
  const KILL_TOKEN_RE = /^[\x21-\x7e]{1,512}$/;
  const STAMP_RE =
    /\[\s*apex-eyes\s*·\s*repo\s*:\s*([^\s·\]]+)\s*·\s*branch\s*:\s*([^\]\r\n]+?)\s*\]/g;
  const TITLE_PREFIX_RE = /^\[([A-Za-z0-9._-]{1,128})\](?:\s+|$)/;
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

  function sanitizeBranch(raw) {
    if (typeof raw !== "string") {
      return "none";
    }
    const cleaned = raw.replace(/[\r\n\t[\]\x00-\x1f\x7f]+/g, "").trim();
    return cleaned.length > 0 ? cleaned.slice(0, 128) : "none";
  }

  function parseApexEyesStamps(text) {
    if (typeof text !== "string" || text.indexOf("apex-eyes") === -1) {
      return [];
    }
    const stamps = [];
    STAMP_RE.lastIndex = 0;
    let match = STAMP_RE.exec(text);
    while (match !== null) {
      const project = match[1].trim();
      const branch = sanitizeBranch(match[2]);
      if (isValidRepoSlug(project)) {
        stamps.push({
          project,
          branch,
          raw: match[0],
        });
      }
      match = STAMP_RE.exec(text);
    }
    return stamps;
  }

  function pickActiveStamp(stamps) {
    if (!Array.isArray(stamps) || stamps.length === 0) {
      return null;
    }
    let fallbackWorkspace = null;
    let latestConcrete = null;
    for (let i = 0; i < stamps.length; i += 1) {
      const item = stamps[i];
      if (!item || !isValidRepoSlug(item.project)) {
        continue;
      }
      if (item.project === "workspace") {
        fallbackWorkspace = item;
      } else {
        latestConcrete = item;
      }
    }
    return latestConcrete || fallbackWorkspace;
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

  function stripTitlePrefix(title, expectedProject) {
    if (typeof title !== "string") {
      return "";
    }
    let current = title;
    if (typeof expectedProject === "string" && expectedProject.length > 0) {
      const exactPrefix = `[${expectedProject}]`;
      if (current === exactPrefix) {
        return "";
      }
      if (current.startsWith(`${exactPrefix} `)) {
        return current.slice(exactPrefix.length + 1).trimStart();
      }
      return current;
    }
    while (TITLE_PREFIX_RE.test(current)) {
      const match = TITLE_PREFIX_RE.exec(current);
      if (!match || !isValidRepoSlug(match[1])) {
        break;
      }
      current = current.slice(match[0].length);
    }
    return current;
  }

  function formatPrefixedTitle(title, project) {
    const base = stripTitlePrefix(typeof title === "string" ? title : "");
    if (!isValidRepoSlug(project)) {
      return base;
    }
    return base ? `[${project}] ${base}` : `[${project}]`;
  }

  function createThreadRepoStore(storageImpl, options) {
    const opts = options && typeof options === "object" ? options : {};
    const storageKey =
      typeof opts.key === "string" && opts.key.length > 0 ? opts.key : THREAD_REPO_STORAGE_KEY;
    const maxEntries =
      Number.isInteger(opts.maxEntries) && opts.maxEntries > 0
        ? opts.maxEntries
        : THREAD_REPO_MAX_ENTRIES;
    const nowFn = typeof opts.now === "function" ? opts.now : Date.now;

    function loadEntries() {
      if (!storageImpl || typeof storageImpl.getItem !== "function") {
        return [];
      }
      let raw = null;
      try {
        raw = storageImpl.getItem(storageKey);
      } catch (_err) {
        return [];
      }
      if (!raw || typeof raw !== "string") {
        return [];
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (_err) {
        return [];
      }
      if (!parsed || !Array.isArray(parsed.entries)) {
        return [];
      }
      const clean = [];
      const seen = new Set();
      for (let i = 0; i < parsed.entries.length; i += 1) {
        const pair = parsed.entries[i];
        if (!Array.isArray(pair) || pair.length !== 2) {
          continue;
        }
        const [threadId, meta] = pair;
        if (
          typeof threadId !== "string" ||
          threadId.length === 0 ||
          threadId.length > 256 ||
          seen.has(threadId)
        ) {
          continue;
        }
        if (!meta || typeof meta !== "object" || !isValidRepoSlug(meta.project)) {
          continue;
        }
        seen.add(threadId);
        clean.push([
          threadId,
          {
            project: meta.project,
            branch: sanitizeBranch(meta.branch),
            updatedAt: typeof meta.updatedAt === "number" ? meta.updatedAt : 0,
          },
        ]);
      }
      if (clean.length > maxEntries) {
        return clean.slice(clean.length - maxEntries);
      }
      return clean;
    }

    function saveEntries(entries) {
      if (!storageImpl || typeof storageImpl.setItem !== "function") {
        return false;
      }
      try {
        storageImpl.setItem(storageKey, JSON.stringify({ v: 1, entries }));
        return true;
      } catch (_err) {
        return false;
      }
    }

    function get(threadId) {
      if (typeof threadId !== "string" || threadId.length === 0) {
        return null;
      }
      const entries = loadEntries();
      const idx = entries.findIndex((item) => item[0] === threadId);
      if (idx === -1) {
        return null;
      }
      const [found] = entries.splice(idx, 1);
      entries.push(found);
      saveEntries(entries);
      return { ...found[1] };
    }

    function set(threadId, stamp) {
      if (
        typeof threadId !== "string" ||
        threadId.length === 0 ||
        threadId.length > 256 ||
        !stamp ||
        !isValidRepoSlug(stamp.project)
      ) {
        return false;
      }
      const entries = loadEntries().filter((item) => item[0] !== threadId);
      entries.push([
        threadId,
        {
          project: stamp.project,
          branch: sanitizeBranch(stamp.branch),
          updatedAt: nowFn(),
        },
      ]);
      while (entries.length > maxEntries) {
        entries.shift();
      }
      return saveEntries(entries);
    }

    function remove(threadId) {
      if (typeof threadId !== "string" || threadId.length === 0) {
        return false;
      }
      const entries = loadEntries();
      const next = entries.filter((item) => item[0] !== threadId);
      if (next.length === entries.length) {
        return false;
      }
      return saveEntries(next);
    }

    function size() {
      return loadEntries().length;
    }

    return {
      get,
      set,
      delete: remove,
      size,
    };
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
          detail: detail || "Configure origin and kill token in the apex-eyes extension popup.",
        };
      case KILL_ERROR_CODES.PERMISSION_DENIED:
        return {
          label: "Grant host",
          detail: detail || "Open the apex-eyes popup and save to grant origin permission.",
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
      label: "Off",
      detail: "Click twice within 3s to stop apex-eyes and Tailscale Funnel.",
    });
    let confirmTimerId = null;
    let errorTimerId = null;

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
      clearAllTimers();
      return setState({
        status: "idle",
        label: "Off",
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
        clearAllTimers();
        setState({
          status: "confirming",
          label: "Kill Funnel?",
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
        response = {
          ok: false,
          code: KILL_ERROR_CODES.NETWORK_ERROR,
          error: "Could not communicate with extension service worker.",
        };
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
    SHUTDOWN_TIMEOUT_MS,
    ERROR_RESET_MS,
    THREAD_REPO_STORAGE_KEY,
    THREAD_REPO_MAX_ENTRIES,
    MAX_KILL_TOKEN_LENGTH,
    MAX_SLUG_LENGTH,
    STORAGE_KEYS,
    MSG,
    KILL_ERROR_CODES,
    isValidRepoSlug,
    sanitizeBranch,
    parseApexEyesStamps,
    pickActiveStamp,
    validateOrigin,
    validateKillToken,
    stripTitlePrefix,
    formatPrefixedTitle,
    createThreadRepoStore,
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
