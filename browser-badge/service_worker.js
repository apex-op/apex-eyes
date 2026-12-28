(function initApexEyesServiceWorker(globalScope) {
  "use strict";

  if (typeof importScripts === "function") {
    importScripts("shared.js");
  }

  const shared =
    globalScope.ApexEyesShared ||
    (typeof require === "function" ? require("./shared.js") : null);

  if (!shared) {
    return;
  }

  function isExtensionPageSender(sender, runtimeId) {
    if (!sender || typeof runtimeId !== "string" || runtimeId.length === 0) {
      return false;
    }
    if (sender.id !== runtimeId) {
      return false;
    }
    const url = typeof sender.url === "string" ? sender.url : "";
    return url.startsWith(`chrome-extension://${runtimeId}/`);
  }

  function isAuthorizedSender(sender, runtimeId) {
    return isExtensionPageSender(sender, runtimeId);
  }

  async function resolveAuthorizedConfig({ storage, permissions }) {
    const stored = await storage.get([shared.STORAGE_KEYS.ORIGIN, shared.STORAGE_KEYS.KILL_TOKEN]);
    const originCheck = shared.validateOrigin(stored ? stored[shared.STORAGE_KEYS.ORIGIN] : "");
    const tokenCheck = shared.validateKillToken(
      stored ? stored[shared.STORAGE_KEYS.KILL_TOKEN] : ""
    );

    if (!originCheck.ok || !tokenCheck.ok) {
      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.NOT_CONFIGURED,
        error: "Configure a valid apex-eyes origin and kill token in Settings.",
      };
    }

    let hasPermission = false;
    if (permissions && typeof permissions.contains === "function") {
      try {
        hasPermission = Boolean(
          await permissions.contains({ origins: [originCheck.permissionPattern] })
        );
      } catch (_err) {
        hasPermission = false;
      }
    }

    if (!hasPermission) {
      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.PERMISSION_DENIED,
        error: "Host permission not granted for the configured apex-eyes origin.",
      };
    }

    return {
      ok: true,
      origin: originCheck.origin,
      token: tokenCheck.token,
    };
  }

  async function handleGetStatus({ storage, permissions }) {
    const stored = await storage.get([shared.STORAGE_KEYS.ORIGIN, shared.STORAGE_KEYS.KILL_TOKEN]);
    const originCheck = shared.validateOrigin(stored ? stored[shared.STORAGE_KEYS.ORIGIN] : "");
    const tokenCheck = shared.validateKillToken(
      stored ? stored[shared.STORAGE_KEYS.KILL_TOKEN] : ""
    );
    let hasPermission = false;
    if (originCheck.ok && permissions && typeof permissions.contains === "function") {
      try {
        hasPermission = Boolean(
          await permissions.contains({ origins: [originCheck.permissionPattern] })
        );
      } catch (_err) {
        hasPermission = false;
      }
    }
    return {
      ok: true,
      configured: originCheck.ok && tokenCheck.ok,
      origin: originCheck.ok ? originCheck.origin : null,
      permissionPattern: originCheck.ok ? originCheck.permissionPattern : null,
      hasToken: tokenCheck.ok,
      hasPermission,
    };
  }

  async function handleLiveStatusRequest({ storage, permissions, fetchImpl, timeoutMs }) {
    const effectiveTimeout =
      Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : shared.STATUS_TIMEOUT_MS;
    const doFetch = typeof fetchImpl === "function" ? fetchImpl : fetch;

    const config = await resolveAuthorizedConfig({ storage, permissions });
    if (!config.ok) {
      return config;
    }

    const controller = new AbortController();
    const timerId = setTimeout(() => {
      controller.abort();
    }, effectiveTimeout);

    try {
      const response = await doFetch(`${config.origin}/status`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${config.token}`,
          Accept: "application/json",
        },
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        signal: controller.signal,
      });

      if (response.status === 200) {
        let payload = null;
        try {
          payload = await response.json();
        } catch (_err) {
          payload = null;
        }
        if (
          payload &&
          typeof payload === "object" &&
          typeof payload.active === "boolean" &&
          Array.isArray(payload.repos)
        ) {
          const seen = new Set();
          const repos = [];
          for (let i = 0; i < payload.repos.length; i += 1) {
            const slug = payload.repos[i];
            if (shared.isValidRepoSlug(slug) && !seen.has(slug)) {
              seen.add(slug);
              repos.push(slug);
            }
          }
          repos.sort();
          return {
            ok: true,
            active: payload.active,
            repos,
            status: 200,
          };
        }
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.HTTP_ERROR,
          status: 200,
          error: "Unexpected payload from /status endpoint.",
        };
      }

      if (response.status === 401 || response.status === 403) {
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.AUTH_ERROR,
          status: response.status,
          error:
            response.status === 403
              ? "Token rejected: a dedicated kill-only token is required."
              : "Kill token unauthorized or revoked.",
        };
      }

      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.HTTP_ERROR,
        status: response.status,
        error: `Status request failed with HTTP ${response.status}.`,
      };
    } catch (err) {
      if (err && err.name === "AbortError") {
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
          error: "Status request timed out.",
        };
      }
      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
        error: "Could not reach configured apex-eyes origin.",
      };
    } finally {
      clearTimeout(timerId);
    }
  }

  async function handleKillRequest({ storage, permissions, fetchImpl, timeoutMs }) {
    const effectiveTimeout =
      Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : shared.SHUTDOWN_TIMEOUT_MS;
    const doFetch = typeof fetchImpl === "function" ? fetchImpl : fetch;

    const config = await resolveAuthorizedConfig({ storage, permissions });
    if (!config.ok) {
      return config;
    }

    const controller = new AbortController();
    const timerId = setTimeout(() => {
      controller.abort();
    }, effectiveTimeout);

    try {
      const response = await doFetch(`${config.origin}/shutdown`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${config.token}`,
          Accept: "application/json",
        },
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        signal: controller.signal,
      });

      if (response.status === 200) {
        let payload = null;
        try {
          payload = await response.json();
        } catch (_err) {
          payload = null;
        }
        if (payload && payload.status === "shutting_down") {
          return { ok: true, status: 200 };
        }
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.HTTP_ERROR,
          status: 200,
          error: "Unexpected payload from /shutdown endpoint.",
        };
      }

      if (response.status === 401 || response.status === 403) {
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.AUTH_ERROR,
          status: response.status,
          error:
            response.status === 403
              ? "Token rejected: a dedicated kill-only token is required."
              : "Kill token unauthorized or revoked.",
        };
      }

      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.HTTP_ERROR,
        status: response.status,
        error: `Shutdown request failed with HTTP ${response.status}.`,
      };
    } catch (err) {
      if (err && err.name === "AbortError") {
        return {
          ok: false,
          code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
          error: "Shutdown request timed out.",
        };
      }
      return {
        ok: false,
        code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
        error: "Could not reach configured apex-eyes origin.",
      };
    } finally {
      clearTimeout(timerId);
    }
  }

  const exported = Object.freeze({
    isExtensionPageSender,
    isAuthorizedSender,
    handleGetStatus,
    handleLiveStatusRequest,
    handleKillRequest,
  });

  if (globalScope && typeof globalScope === "object") {
    globalScope.ApexEyesServiceWorker = exported;
  }
  if (typeof module === "object" && module && module.exports) {
    module.exports = exported;
  }

  if (
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    chrome.runtime.onMessage &&
    typeof chrome.runtime.onMessage.addListener === "function"
  ) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!message || typeof message.type !== "string") {
        return false;
      }

      if (!isExtensionPageSender(sender, chrome.runtime.id)) {
        sendResponse({
          ok: false,
          code: shared.KILL_ERROR_CODES.UNAUTHORIZED_SENDER,
          error: "Messages are restricted to the apex-eyes extension popup.",
        });
        return false;
      }

      if (message.type === shared.MSG.GET_STATUS) {
        handleGetStatus({
          storage: chrome.storage.local,
          permissions: chrome.permissions,
        })
          .then(sendResponse)
          .catch(() => {
            sendResponse({
              ok: false,
              code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
              error: "Failed to read extension configuration.",
            });
          });
        return true;
      }

      if (message.type === shared.MSG.CHECK_DAEMON_STATUS) {
        handleLiveStatusRequest({
          storage: chrome.storage.local,
          permissions: chrome.permissions,
          fetchImpl: fetch,
          timeoutMs: shared.STATUS_TIMEOUT_MS,
        })
          .then(sendResponse)
          .catch(() => {
            sendResponse({
              ok: false,
              code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
              error: "Unexpected failure querying daemon status.",
            });
          });
        return true;
      }

      if (message.type === shared.MSG.KILL_FUNNEL) {
        handleKillRequest({
          storage: chrome.storage.local,
          permissions: chrome.permissions,
          fetchImpl: fetch,
          timeoutMs: shared.SHUTDOWN_TIMEOUT_MS,
        })
          .then(sendResponse)
          .catch(() => {
            sendResponse({
              ok: false,
              code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
              error: "Unexpected failure sending shutdown request.",
            });
          });
        return true;
      }

      return false;
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
