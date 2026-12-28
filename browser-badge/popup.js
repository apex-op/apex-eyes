(function initApexEyesPopup(globalScope) {
  "use strict";

  const shared = globalScope.ApexEyesShared;
  if (!shared || typeof document === "undefined") {
    return;
  }

  const formEl = document.getElementById("config-form");
  const originInput = document.getElementById("origin-input");
  const tokenInput = document.getElementById("token-input");
  const tokenHint = document.getElementById("token-hint");
  const clearBtn = document.getElementById("clear-btn");
  const statusChip = document.getElementById("status-chip");
  const statusMessage = document.getElementById("status-message");
  const killBtn = document.getElementById("kill-btn");

  let hasStoredToken = false;

  function setMessage(text, tone) {
    statusMessage.textContent = text;
    if (tone) {
      statusMessage.setAttribute("data-tone", tone);
    } else {
      statusMessage.removeAttribute("data-tone");
    }
  }

  function sendMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (response) => {
        const lastErr = chrome.runtime.lastError;
        if (lastErr) {
          resolve({
            ok: false,
            code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
            error: lastErr.message || "Service worker unavailable.",
          });
          return;
        }
        resolve(response || { ok: false, error: "Empty response from service worker." });
      });
    });
  }

  let lastKillStatus = "idle";
  const killController = shared.createKillSwitchController({
    sendKill: () => sendMessage({ type: shared.MSG.KILL_FUNNEL }),
    onStateChange(state) {
      const prevStatus = lastKillStatus;
      lastKillStatus = state.status;
      killBtn.setAttribute("data-state", state.status);
      killBtn.textContent = state.label;
      killBtn.disabled = state.status === "stopping" || state.status === "stopped";
      if (state.status === "stopped") {
        setMessage(state.detail, "ok");
      } else if (state.status === "error") {
        setMessage(state.detail, "error");
      } else if (state.status === "confirming" || state.status === "stopping") {
        setMessage(state.detail, "");
      } else if (
        state.status === "idle" &&
        (prevStatus === "confirming" || prevStatus === "error")
      ) {
        setMessage("", "");
      }
    },
  });

  async function refreshStatus() {
    const status = await sendMessage({ type: shared.MSG.GET_STATUS });
    if (!status || !status.ok) {
      statusChip.textContent = "Error";
      statusChip.setAttribute("data-ready", "false");
      return;
    }

    hasStoredToken = Boolean(status.hasToken);
    if (status.origin) {
      originInput.value = status.origin;
    }

    if (hasStoredToken) {
      tokenHint.textContent = "Kill token saved. Leave blank to keep existing token.";
    } else {
      tokenHint.textContent = "Stored locally in chrome.storage.local; never echoed back.";
    }

    if (status.configured && status.hasPermission) {
      statusChip.textContent = "Ready";
      statusChip.setAttribute("data-ready", "true");
    } else if (status.configured && !status.hasPermission) {
      statusChip.textContent = "Grant host";
      statusChip.setAttribute("data-ready", "false");
    } else {
      statusChip.textContent = "Not configured";
      statusChip.setAttribute("data-ready", "false");
    }
  }

  formEl.addEventListener("submit", async (event) => {
    event.preventDefault();

    const originCheck = shared.validateOrigin(originInput.value);
    if (!originCheck.ok) {
      setMessage(originCheck.error, "error");
      return;
    }

    const rawToken = tokenInput.value.trim();
    let tokenToSave = null;
    if (rawToken.length > 0) {
      const tokenCheck = shared.validateKillToken(rawToken);
      if (!tokenCheck.ok) {
        setMessage(tokenCheck.error, "error");
        return;
      }
      tokenToSave = tokenCheck.token;
    } else if (!hasStoredToken) {
      setMessage("Kill token is required.", "error");
      return;
    }

    let granted = false;
    try {
      granted = Boolean(
        await chrome.permissions.request({
          origins: [originCheck.permissionPattern],
        })
      );
    } catch (_err) {
      granted = false;
    }

    if (!granted) {
      setMessage(`Host permission denied for ${originCheck.permissionPattern}.`, "error");
      return;
    }

    const existing = await chrome.storage.local.get([shared.STORAGE_KEYS.PERMISSION_ORIGIN]);
    const previousPattern = existing ? existing[shared.STORAGE_KEYS.PERMISSION_ORIGIN] : null;

    const toStore = {
      [shared.STORAGE_KEYS.ORIGIN]: originCheck.origin,
      [shared.STORAGE_KEYS.PERMISSION_ORIGIN]: originCheck.permissionPattern,
    };
    if (tokenToSave !== null) {
      toStore[shared.STORAGE_KEYS.KILL_TOKEN] = tokenToSave;
    }

    await chrome.storage.local.set(toStore);
    tokenInput.value = "";

    if (previousPattern && previousPattern !== originCheck.permissionPattern) {
      try {
        await chrome.permissions.remove({ origins: [previousPattern] });
      } catch (_err) {
        // Ignore if the previous origin permission was already revoked.
      }
    }

    await refreshStatus();
    setMessage("Saved origin, kill token, and single-origin host permission.", "ok");
  });

  clearBtn.addEventListener("click", async () => {
    const existing = await chrome.storage.local.get([
      shared.STORAGE_KEYS.ORIGIN,
      shared.STORAGE_KEYS.PERMISSION_ORIGIN,
    ]);
    const patterns = new Set();
    if (existing && typeof existing[shared.STORAGE_KEYS.PERMISSION_ORIGIN] === "string") {
      patterns.add(existing[shared.STORAGE_KEYS.PERMISSION_ORIGIN]);
    }
    if (existing && typeof existing[shared.STORAGE_KEYS.ORIGIN] === "string") {
      const parsed = shared.validateOrigin(existing[shared.STORAGE_KEYS.ORIGIN]);
      if (parsed.ok) {
        patterns.add(parsed.permissionPattern);
      }
    }

    await chrome.storage.local.remove([
      shared.STORAGE_KEYS.ORIGIN,
      shared.STORAGE_KEYS.KILL_TOKEN,
      shared.STORAGE_KEYS.PERMISSION_ORIGIN,
    ]);

    for (const pattern of patterns) {
      try {
        await chrome.permissions.remove({ origins: [pattern] });
      } catch (_err) {
        // Ignore if already revoked.
      }
    }

    originInput.value = "";
    tokenInput.value = "";
    killController.resetToIdle();
    await refreshStatus();
    setMessage("Cleared stored origin, kill token, and host permission.", "ok");
  });

  killBtn.addEventListener("click", () => {
    killController.handleClick();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && killController.getState().status === "confirming") {
      killController.cancel();
      setMessage("Kill switch confirmation cancelled.", "");
    }
  });

  refreshStatus();
})(typeof globalThis !== "undefined" ? globalThis : self);
