(function initApexEyesPopup(globalScope) {
  "use strict";

  const shared = globalScope.ApexEyesShared;
  if (!shared || typeof document === "undefined") {
    return;
  }

  const formEl = document.getElementById("config-form");
  const settingsPanel = document.getElementById("settings-panel");
  const settingsToggle = document.getElementById("settings-toggle");
  const originInput = document.getElementById("origin-input");
  const tokenInput = document.getElementById("token-input");
  const tokenHint = document.getElementById("token-hint");
  const clearBtn = document.getElementById("clear-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const statusChip = document.getElementById("status-chip");
  const statusChipLabel = document.getElementById("status-chip-label");
  const originCaption = document.getElementById("origin-caption");
  const reposList = document.getElementById("repos-list");
  const reposEmpty = document.getElementById("repos-empty");
  const statusMessage = document.getElementById("status-message");
  const killBtn = document.getElementById("kill-btn");

  let hasStoredToken = false;
  let storedPermissionPattern = null;
  let isReadyForLiveCheck = false;
  let liveCheckInFlight = false;

  function setMessage(text, tone) {
    statusMessage.textContent = text;
    if (tone) {
      statusMessage.setAttribute("data-tone", tone);
    } else {
      statusMessage.removeAttribute("data-tone");
    }
  }

  function setStatusChip(label, state) {
    if (statusChipLabel) {
      statusChipLabel.textContent = label;
    } else {
      statusChip.textContent = label;
    }
    statusChip.setAttribute("data-state", state);
  }

  function setSettingsExpanded(expanded) {
    const isOpen = Boolean(expanded);
    settingsPanel.hidden = !isOpen;
    settingsToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
  }

  function clearRepoChips() {
    while (reposList.firstChild) {
      reposList.removeChild(reposList.firstChild);
    }
  }

  function renderRepos(repos, emptyText) {
    clearRepoChips();
    if (Array.isArray(repos) && repos.length > 0) {
      for (let i = 0; i < repos.length; i += 1) {
        const chip = document.createElement("span");
        chip.className = "repo-chip";
        chip.textContent = repos[i];
        reposList.appendChild(chip);
      }
      reposList.hidden = false;
      reposEmpty.hidden = true;
      reposEmpty.textContent = "";
      return;
    }
    reposList.hidden = true;
    reposEmpty.hidden = false;
    reposEmpty.textContent = emptyText;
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
    onGlobalStopped() {
      setStatusChip("OFF", "off");
      renderRepos([], "Daemon stopped.");
    },
  });

  async function refreshLiveStatus() {
    if (!isReadyForLiveCheck || liveCheckInFlight) {
      return;
    }
    liveCheckInFlight = true;
    refreshBtn.disabled = true;
    setStatusChip("Checking…", "checking");

    const live = await sendMessage({ type: shared.MSG.CHECK_DAEMON_STATUS });
    liveCheckInFlight = false;
    refreshBtn.disabled = !isReadyForLiveCheck;

    if (live && live.ok === true) {
      if (live.active === true) {
        setStatusChip("ON", "on");
        renderRepos(live.repos, "No repositories mounted.");
        if (killController.getState().status === "stopped") {
          killController.resetToIdle();
        }
      } else {
        setStatusChip("OFF", "off");
        renderRepos([], "Daemon is stopped.");
      }
      return;
    }

    const code = live && typeof live.code === "string" ? live.code : "";
    const status = live && typeof live.status === "number" ? live.status : null;

    if (code === shared.KILL_ERROR_CODES.AUTH_ERROR) {
      setStatusChip("Auth error", "auth-error");
      renderRepos([], "Kill token rejected (401/403). Update token in Settings.");
      if (live && live.error) {
        setMessage(live.error, "error");
      }
      return;
    }

    if (
      code === shared.KILL_ERROR_CODES.NETWORK_ERROR ||
      (code === shared.KILL_ERROR_CODES.HTTP_ERROR &&
        (status === 502 || status === 503 || status === 504))
    ) {
      setStatusChip("OFF", "off");
      renderRepos([], "Daemon unreachable or Funnel is off.");
      return;
    }

    if (code === shared.KILL_ERROR_CODES.NOT_CONFIGURED) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Not configured", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Configure origin and kill token in Settings.");
      return;
    }

    if (code === shared.KILL_ERROR_CODES.PERMISSION_DENIED) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Grant host", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Click Save in Settings to grant host permission.");
      return;
    }

    setStatusChip(status ? `Error ${status}` : "Error", "error");
    renderRepos([], (live && live.error) || "Unable to query daemon status.");
  }

  async function refreshStatus({ preserveSettingsState = false } = {}) {
    const status = await sendMessage({ type: shared.MSG.GET_STATUS });
    if (!status || !status.ok) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Error", "error");
      originCaption.textContent = "Unable to load local configuration";
      renderRepos([], (status && status.error) || "Service worker unavailable.");
      return;
    }

    hasStoredToken = Boolean(status.hasToken);
    storedPermissionPattern = status.permissionPattern || null;

    if (status.origin) {
      originInput.value = status.origin;
      originCaption.textContent = status.origin;
    } else {
      originCaption.textContent = "No origin configured";
    }

    if (hasStoredToken) {
      tokenHint.textContent = "Kill token saved. Leave blank to keep existing token.";
    } else {
      tokenHint.textContent = "Stored locally in chrome.storage.local; never echoed back.";
    }

    if (status.configured && status.hasPermission) {
      isReadyForLiveCheck = true;
      refreshBtn.disabled = false;
      if (!preserveSettingsState) {
        setSettingsExpanded(false);
      }
      await refreshLiveStatus();
    } else if (status.configured && !status.hasPermission) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Grant host", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Credentials saved. Click Save to grant host permission.");
    } else {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Not configured", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Configure origin and kill token to check live status.");
    }
  }

  settingsToggle.addEventListener("click", () => {
    setSettingsExpanded(settingsPanel.hidden);
  });

  refreshBtn.addEventListener("click", () => {
    refreshLiveStatus();
  });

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

    const previousPattern = storedPermissionPattern;
    const toStore = {
      [shared.STORAGE_KEYS.ORIGIN]: originCheck.origin,
      [shared.STORAGE_KEYS.PERMISSION_ORIGIN]: originCheck.permissionPattern,
    };
    if (tokenToSave !== null) {
      toStore[shared.STORAGE_KEYS.KILL_TOKEN] = tokenToSave;
    }

    // Persist credentials strictly BEFORE chrome.permissions.request(...) so Brave
    // closing the popup on the native host-permission dialog never discards inputs.
    await chrome.storage.local.set(toStore);
    hasStoredToken = true;
    storedPermissionPattern = originCheck.permissionPattern;
    tokenInput.value = "";
    originCaption.textContent = originCheck.origin;
    tokenHint.textContent = "Kill token saved. Leave blank to keep existing token.";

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
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Grant host", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Credentials saved. Click Save again to grant host permission.");
      setMessage(
        `Saved credentials, but host permission was denied for ${originCheck.permissionPattern}.`,
        "error"
      );
      return;
    }

    if (previousPattern && previousPattern !== originCheck.permissionPattern) {
      try {
        await chrome.permissions.remove({ origins: [previousPattern] });
      } catch (_err) {
        // Ignore if the previous origin permission was already revoked.
      }
    }

    setMessage("Saved origin, kill token, and host permission.", "ok");
    await refreshStatus();
  });

  clearBtn.addEventListener("click", async () => {
    const existing = await chrome.storage.local.get([
      shared.STORAGE_KEYS.ORIGIN,
      shared.STORAGE_KEYS.PERMISSION_ORIGIN,
    ]);
    const patterns = new Set();
    if (storedPermissionPattern) {
      patterns.add(storedPermissionPattern);
    }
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
    hasStoredToken = false;
    storedPermissionPattern = null;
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
