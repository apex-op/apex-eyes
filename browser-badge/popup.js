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
  const saveBtn = document.getElementById("save-btn");
  const clearBtn = document.getElementById("clear-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const statusChip = document.getElementById("status-chip");
  const statusChipLabel = document.getElementById("status-chip-label");
  const reposList = document.getElementById("repos-list");
  const reposEmpty = document.getElementById("repos-empty");
  const grantHostBtn = document.getElementById("grant-host-btn");
  const statusMessage = document.getElementById("status-message");
  const killBtn = document.getElementById("kill-btn");

  const TOKEN_PLACEHOLDER_EMPTY = "Paste kill-only token";
  const TOKEN_PLACEHOLDER_SAVED = "Saved — leave blank to keep";

  let hasStoredToken = false;
  let storedPermissionPattern = null;
  let isReadyForLiveCheck = false;
  let statusRequestSeq = 0;
  let liveStatusErrorShown = false;
  let configMutationInFlight = false;

  function setMessage(text, tone) {
    liveStatusErrorShown = false;
    const normalized = typeof text === "string" ? text.trim() : "";
    statusMessage.textContent = normalized;
    statusMessage.hidden = normalized.length === 0;
    if (normalized.length > 0 && tone) {
      statusMessage.setAttribute("data-tone", tone);
    } else {
      statusMessage.removeAttribute("data-tone");
    }
  }

  function setConfigMutationBusy(busy) {
    configMutationInFlight = Boolean(busy);
    if (saveBtn) {
      saveBtn.disabled = configMutationInFlight;
    }
    if (clearBtn) {
      clearBtn.disabled = configMutationInFlight;
    }
    if (grantHostBtn) {
      grantHostBtn.disabled = configMutationInFlight;
    }
  }

  function setGrantHostVisible(visible) {
    if (grantHostBtn) {
      grantHostBtn.hidden = !visible;
    }
  }

  function syncTokenInputState(saved) {
    const isSaved = Boolean(saved);
    if (tokenInput) {
      tokenInput.placeholder = isSaved ? TOKEN_PLACEHOLDER_SAVED : TOKEN_PLACEHOLDER_EMPTY;
    }
    if (tokenHint) {
      tokenHint.textContent = isSaved
        ? "Kill token saved. Leave blank to keep existing token."
        : "Stored locally in chrome.storage.local; never echoed back.";
    }
  }

  async function revokeHostPermissions({ keepPattern = null, fallbackPatterns = [] } = {}) {
    if (!chrome.permissions || typeof chrome.permissions.remove !== "function") {
      return;
    }
    const candidates = new Set();
    let enumerated = false;
    if (typeof chrome.permissions.getAll === "function") {
      try {
        const current = await chrome.permissions.getAll();
        if (current && Array.isArray(current.origins)) {
          enumerated = true;
          for (let i = 0; i < current.origins.length; i += 1) {
            const origin = current.origins[i];
            if (typeof origin === "string" && origin.length > 0) {
              candidates.add(origin);
            }
          }
        }
      } catch (_err) {
        // Fall back to explicitly known patterns if getAll() fails.
      }
    }

    if (!enumerated && Array.isArray(fallbackPatterns)) {
      for (let i = 0; i < fallbackPatterns.length; i += 1) {
        const pattern = fallbackPatterns[i];
        if (typeof pattern === "string" && pattern.length > 0) {
          candidates.add(pattern);
        }
      }
    }

    if (typeof keepPattern === "string" && keepPattern.length > 0) {
      candidates.delete(keepPattern);
    }

    const toRemove = Array.from(candidates);
    if (toRemove.length === 0) {
      return;
    }

    try {
      await chrome.permissions.remove({ origins: toRemove });
    } catch (_err) {
      for (let i = 0; i < toRemove.length; i += 1) {
        try {
          await chrome.permissions.remove({ origins: [toRemove[i]] });
        } catch (_singleErr) {
          // Ignore individual origins that were already revoked or non-removable.
        }
      }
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
        (prevStatus === "confirming" ||
          prevStatus === "error" ||
          prevStatus === "stopped" ||
          prevStatus === "stopping")
      ) {
        setMessage("", "");
      }
    },
    onGlobalStopped() {
      statusRequestSeq += 1;
      refreshBtn.disabled = !isReadyForLiveCheck;
      setStatusChip("OFF", "off");
      renderRepos([], "No active session.");
    },
  });

  async function refreshLiveStatus() {
    if (!isReadyForLiveCheck) {
      return;
    }
    const reqSeq = ++statusRequestSeq;
    refreshBtn.disabled = true;
    setStatusChip("Checking…", "checking");

    let live;
    try {
      live = await sendMessage({ type: shared.MSG.CHECK_DAEMON_STATUS });
    } catch (_err) {
      if (reqSeq !== statusRequestSeq) {
        return;
      }
      live = {
        ok: false,
        code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
        error: "Could not communicate with extension service worker.",
      };
    } finally {
      if (reqSeq === statusRequestSeq) {
        refreshBtn.disabled = !isReadyForLiveCheck;
      }
    }

    if (reqSeq !== statusRequestSeq) {
      return;
    }

    if (live && live.ok === true) {
      setGrantHostVisible(false);
      if (liveStatusErrorShown) {
        setMessage("", "");
      }
      if (live.active === true) {
        setStatusChip("ON", "on");
        renderRepos(live.repos, "No repositories mounted.");
        if (killController.getState().status === "stopped") {
          killController.resetToIdle();
        }
      } else {
        setStatusChip("OFF", "off");
        renderRepos([], "No active session.");
      }
      return;
    }

    const code = live && typeof live.code === "string" ? live.code : "";
    const status = live && typeof live.status === "number" ? live.status : null;

    if (code === shared.KILL_ERROR_CODES.AUTH_ERROR) {
      setGrantHostVisible(false);
      setStatusChip("Auth error", "auth-error");
      renderRepos([], "Kill token rejected (401/403). Update token in Settings.");
      if (live && live.error) {
        setMessage(live.error, "error");
        liveStatusErrorShown = true;
      } else if (liveStatusErrorShown) {
        setMessage("", "");
      }
      return;
    }

    if (liveStatusErrorShown) {
      setMessage("", "");
    }

    if (
      code === shared.KILL_ERROR_CODES.NETWORK_ERROR ||
      (code === shared.KILL_ERROR_CODES.HTTP_ERROR && (status === 502 || status === 504))
    ) {
      setGrantHostVisible(false);
      setStatusChip("OFF", "off");
      renderRepos([], "No active session.");
      return;
    }

    if (code === shared.KILL_ERROR_CODES.NOT_CONFIGURED) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setGrantHostVisible(false);
      setStatusChip("Not configured", "setup");
      setSettingsExpanded(true);
      renderRepos([], "Configure origin and kill token in Settings.");
      return;
    }

    if (code === shared.KILL_ERROR_CODES.PERMISSION_DENIED) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setStatusChip("Grant host", "setup");
      setSettingsExpanded(false);
      setGrantHostVisible(true);
      renderRepos([], "Host permission is required to check live status.");
      return;
    }

    setGrantHostVisible(false);
    setStatusChip(status ? `Error ${status}` : "Error", "error");
    renderRepos([], (live && live.error) || "Unable to query daemon status.");
  }

  async function refreshStatus({ preserveSettingsState = false, focusToggleOnCollapse = false } = {}) {
    const reqSeq = ++statusRequestSeq;
    let status;
    try {
      status = await sendMessage({ type: shared.MSG.GET_STATUS });
    } catch (_err) {
      if (reqSeq !== statusRequestSeq) {
        return;
      }
      status = { ok: false, error: "Service worker unavailable." };
    }
    if (reqSeq !== statusRequestSeq) {
      return;
    }

    if (!status || !status.ok) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setGrantHostVisible(false);
      if (liveStatusErrorShown) {
        setMessage("", "");
      }
      setStatusChip("Error", "error");
      renderRepos([], (status && status.error) || "Service worker unavailable.");
      return;
    }

    hasStoredToken = Boolean(status.hasToken);
    storedPermissionPattern = status.permissionPattern || null;

    if (status.origin) {
      originInput.value = status.origin;
    }

    syncTokenInputState(hasStoredToken);

    if (status.configured && status.hasPermission) {
      isReadyForLiveCheck = true;
      refreshBtn.disabled = false;
      setGrantHostVisible(false);
      if (!preserveSettingsState) {
        const wasOpen = !settingsPanel.hidden;
        setSettingsExpanded(false);
        if (wasOpen && focusToggleOnCollapse && typeof settingsToggle.focus === "function") {
          settingsToggle.focus();
        }
      }
      await refreshLiveStatus();
    } else if (status.configured && !status.hasPermission) {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      if (liveStatusErrorShown) {
        setMessage("", "");
      }
      setStatusChip("Grant host", "setup");
      setGrantHostVisible(true);
      if (!preserveSettingsState) {
        const wasOpen = !settingsPanel.hidden;
        setSettingsExpanded(false);
        if (wasOpen && focusToggleOnCollapse && typeof settingsToggle.focus === "function") {
          settingsToggle.focus();
        }
      }
      renderRepos([], "Credentials saved. Grant host permission to check live status.");
    } else {
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setGrantHostVisible(false);
      if (liveStatusErrorShown) {
        setMessage("", "");
      }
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

  if (grantHostBtn) {
    grantHostBtn.addEventListener("click", async () => {
      if (configMutationInFlight) {
        return;
      }
      const targetPattern = storedPermissionPattern;
      if (!targetPattern) {
        setMessage("Configure a valid origin in Settings first.", "error");
        setGrantHostVisible(false);
        setSettingsExpanded(true);
        return;
      }

      let granted = false;
      let shouldRefresh = false;
      setConfigMutationBusy(true);
      try {
        // Invoke chrome.permissions.request as the first await so Brave keeps
        // the user-gesture activation token for the native permission dialog.
        try {
          granted = Boolean(
            await chrome.permissions.request({
              origins: [targetPattern],
            })
          );
        } catch (_err) {
          granted = false;
        }

        if (granted) {
          statusRequestSeq += 1;
          killController.resetToIdle();
          await revokeHostPermissions({
            keepPattern: targetPattern,
            fallbackPatterns: [],
          });
          setMessage("Host permission granted.", "ok");
          shouldRefresh = true;
        } else {
          setGrantHostVisible(true);
          setMessage(`Host permission was denied for ${targetPattern}.`, "error");
        }
      } finally {
        setConfigMutationBusy(false);
      }

      if (shouldRefresh) {
        await refreshStatus({ focusToggleOnCollapse: true });
      }
    });
  }

  formEl.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (configMutationInFlight) {
      return;
    }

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

    let shouldRefresh = false;
    setConfigMutationBusy(true);
    try {
      // Persist credentials strictly BEFORE chrome.permissions.request(...) so Brave
      // closing the popup on the native host-permission dialog never discards inputs.
      try {
        await chrome.storage.local.set(toStore);
      } catch (err) {
        const detail =
          err && typeof err.message === "string" && err.message.trim().length > 0
            ? err.message.trim()
            : "Failed to save configuration to chrome.storage.local.";
        setMessage(detail, "error");
        return;
      }

      statusRequestSeq += 1;
      hasStoredToken = true;
      storedPermissionPattern = originCheck.permissionPattern;
      tokenInput.value = "";
      syncTokenInputState(true);
      killController.resetToIdle();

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

      await revokeHostPermissions({
        keepPattern: originCheck.permissionPattern,
        fallbackPatterns: previousPattern ? [previousPattern] : [],
      });

      if (!granted) {
        setMessage(
          `Saved credentials, but host permission was denied for ${originCheck.permissionPattern}.`,
          "error"
        );
      } else {
        setMessage("Saved origin, kill token, and host permission.", "ok");
      }
      shouldRefresh = true;
    } finally {
      setConfigMutationBusy(false);
    }

    if (shouldRefresh) {
      await refreshStatus({ focusToggleOnCollapse: true });
    }
  });

  clearBtn.addEventListener("click", async () => {
    if (configMutationInFlight) {
      return;
    }

    setConfigMutationBusy(true);
    try {
      let existing = null;
      try {
        existing = await chrome.storage.local.get([
          shared.STORAGE_KEYS.ORIGIN,
          shared.STORAGE_KEYS.PERMISSION_ORIGIN,
        ]);
      } catch (_err) {
        existing = null;
      }

      const fallbackPatterns = [];
      if (storedPermissionPattern) {
        fallbackPatterns.push(storedPermissionPattern);
      }
      if (existing && typeof existing[shared.STORAGE_KEYS.PERMISSION_ORIGIN] === "string") {
        fallbackPatterns.push(existing[shared.STORAGE_KEYS.PERMISSION_ORIGIN]);
      }
      if (existing && typeof existing[shared.STORAGE_KEYS.ORIGIN] === "string") {
        const parsed = shared.validateOrigin(existing[shared.STORAGE_KEYS.ORIGIN]);
        if (parsed.ok) {
          fallbackPatterns.push(parsed.permissionPattern);
        }
      }

      try {
        await chrome.storage.local.remove([
          shared.STORAGE_KEYS.ORIGIN,
          shared.STORAGE_KEYS.KILL_TOKEN,
          shared.STORAGE_KEYS.PERMISSION_ORIGIN,
        ]);
      } catch (err) {
        const detail =
          err && typeof err.message === "string" && err.message.trim().length > 0
            ? err.message.trim()
            : "Failed to clear stored configuration.";
        setMessage(detail, "error");
        return;
      }

      statusRequestSeq += 1;
      originInput.value = "";
      tokenInput.value = "";
      hasStoredToken = false;
      storedPermissionPattern = null;
      isReadyForLiveCheck = false;
      refreshBtn.disabled = true;
      setGrantHostVisible(false);
      syncTokenInputState(false);
      killController.resetToIdle();

      await revokeHostPermissions({
        keepPattern: null,
        fallbackPatterns,
      });

      await refreshStatus();
      setMessage("Cleared stored origin, kill token, and host permission.", "ok");
    } finally {
      setConfigMutationBusy(false);
    }
  });

  killBtn.addEventListener("click", () => {
    killController.handleClick();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && killController.getState().status === "confirming") {
      if (typeof event.preventDefault === "function") {
        event.preventDefault();
      }
      killController.cancel();
      setMessage("Kill switch confirmation cancelled.", "");
    }
  });

  refreshStatus();
})(typeof globalThis !== "undefined" ? globalThis : self);
