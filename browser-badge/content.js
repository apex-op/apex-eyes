(function initApexEyesContent(globalScope) {
  "use strict";

  const shared =
    globalScope.ApexEyesShared ||
    (typeof require === "function" ? require("./shared.js") : null);
  const adapters =
    globalScope.ApexEyesAdapters ||
    (typeof require === "function" ? require("./adapters.js") : null);

  if (!shared || !adapters) {
    return;
  }

  const SCAN_DEBOUNCE_MS = 150;

  const PILL_STYLES = `
    :host {
      display: inline-flex;
      align-items: center;
      margin-left: 6px;
      vertical-align: middle;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 24px;
      padding: 0 4px 0 8px;
      border-radius: 999px;
      background: rgba(15, 47, 38, 0.92);
      border: 1px solid rgba(52, 211, 153, 0.38);
      color: #a7f3d0;
      font-size: 12px;
      line-height: 1;
      font-weight: 500;
      letter-spacing: 0.01em;
      user-select: none;
      box-sizing: border-box;
    }
    .pill[data-state="confirming"] {
      background: rgba(66, 32, 6, 0.94);
      border-color: rgba(251, 191, 36, 0.55);
      color: #fde68a;
    }
    .pill[data-state="stopped"] {
      background: rgba(30, 41, 59, 0.9);
      border-color: rgba(148, 163, 184, 0.35);
      color: #cbd5e1;
    }
    .pill[data-state="error"] {
      background: rgba(69, 10, 10, 0.92);
      border-color: rgba(248, 113, 113, 0.5);
      color: #fecaca;
    }
    .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #34d399;
      flex-shrink: 0;
    }
    .pill[data-state="confirming"] .dot {
      background: #fbbf24;
    }
    .pill[data-state="stopped"] .dot {
      background: #94a3b8;
    }
    .pill[data-state="error"] .dot {
      background: #f87171;
    }
    .repo {
      max-width: 160px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .sep {
      opacity: 0.55;
    }
    .btn {
      appearance: none;
      border: none;
      background: rgba(255, 255, 255, 0.08);
      color: inherit;
      font: inherit;
      font-size: 11px;
      font-weight: 600;
      line-height: 1;
      padding: 3px 7px;
      border-radius: 999px;
      cursor: pointer;
    }
    .btn:hover:not(:disabled) {
      background: rgba(255, 255, 255, 0.18);
    }
    .btn:focus-visible {
      outline: 2px solid #34d399;
      outline-offset: 1px;
    }
    .btn:disabled {
      cursor: default;
      opacity: 0.78;
    }
  `;

  function createPageBadgeController(options) {
    const opts = options && typeof options === "object" ? options : {};
    const adapter = opts.adapter;
    const doc = opts.doc;
    const win = opts.win;
    const threadStore = opts.threadStore;
    const sendKill = opts.sendKill;
    const setTimer = typeof opts.setTimer === "function" ? opts.setTimer : undefined;
    const clearTimer = typeof opts.clearTimer === "function" ? opts.clearTimer : undefined;

    const rowPills = new WeakMap();
    const activeRecords = new Set();
    let activeTitleProject = null;
    let lastPathname = win && win.location ? win.location.pathname : "";
    let lastPersistedStampKey = null;

    function broadcastStoppedAcrossPills() {
      activeRecords.forEach((record) => {
        if (record.controller.getState().status !== "stopped") {
          record.controller.markStopped();
        }
      });
    }

    function updatePillView(record) {
      const state = record.controller.getState();
      const tooltipBase = `apex-eyes · repo: ${record.project} · branch: ${record.branch}`;
      const fullTooltip = state.detail ? `${tooltipBase} — ${state.detail}` : tooltipBase;

      if (record.pillEl.getAttribute("data-state") !== state.status) {
        record.pillEl.setAttribute("data-state", state.status);
      }
      if (record.pillEl.title !== fullTooltip) {
        record.pillEl.title = fullTooltip;
      }
      if (record.repoEl.textContent !== record.project) {
        record.repoEl.textContent = record.project;
      }
      if (record.btnEl.textContent !== state.label) {
        record.btnEl.textContent = state.label;
      }
      const disabled = state.status === "stopping" || state.status === "stopped";
      if (record.btnEl.disabled !== disabled) {
        record.btnEl.disabled = disabled;
      }
      record.btnEl.setAttribute("aria-label", `${record.project}: ${state.label}`);
    }

    function removePillRecord(record) {
      record.controller.destroy();
      if (record.hostEl.parentNode) {
        record.hostEl.parentNode.removeChild(record.hostEl);
      }
      activeRecords.delete(record);
      rowPills.delete(record.actionRow);
    }

    function mountOrUpdatePill(actionRow, stamp, fromFallback) {
      let record = rowPills.get(actionRow);
      if (record && !record.hostEl.isConnected) {
        removePillRecord(record);
        record = null;
      }

      if (!record) {
        const hostEl = doc.createElement("span");
        hostEl.setAttribute(adapters.BADGE_ATTR, "1");
        const shadow = hostEl.attachShadow({ mode: "open" });

        const styleEl = doc.createElement("style");
        styleEl.textContent = PILL_STYLES;

        const pillEl = doc.createElement("span");
        pillEl.className = "pill";
        pillEl.setAttribute("data-state", "idle");

        const dotEl = doc.createElement("span");
        dotEl.className = "dot";
        dotEl.setAttribute("aria-hidden", "true");

        const repoEl = doc.createElement("span");
        repoEl.className = "repo";

        const sepEl = doc.createElement("span");
        sepEl.className = "sep";
        sepEl.setAttribute("aria-hidden", "true");
        sepEl.textContent = "·";

        const btnEl = doc.createElement("button");
        btnEl.type = "button";
        btnEl.className = "btn";
        btnEl.setAttribute("aria-live", "polite");

        pillEl.appendChild(dotEl);
        pillEl.appendChild(repoEl);
        pillEl.appendChild(sepEl);
        pillEl.appendChild(btnEl);
        shadow.appendChild(styleEl);
        shadow.appendChild(pillEl);

        record = {
          actionRow,
          hostEl,
          pillEl,
          repoEl,
          btnEl,
          project: stamp.project,
          branch: stamp.branch || "none",
          fromFallback: Boolean(fromFallback),
          controller: null,
        };

        record.controller = shared.createKillSwitchController({
          sendKill,
          setTimer,
          clearTimer,
          onStateChange: () => updatePillView(record),
          onGlobalStopped: broadcastStoppedAcrossPills,
        });

        btnEl.addEventListener("click", (event) => {
          if (event && typeof event.stopPropagation === "function") {
            event.stopPropagation();
          }
          record.controller.handleClick();
        });

        actionRow.appendChild(hostEl);
        rowPills.set(actionRow, record);
        activeRecords.add(record);
        updatePillView(record);
        return record;
      }

      const nextBranch = stamp.branch || "none";
      record.fromFallback = Boolean(fromFallback);
      if (record.project !== stamp.project || record.branch !== nextBranch) {
        record.project = stamp.project;
        record.branch = nextBranch;
        updatePillView(record);
      }
      return record;
    }

    function pruneDisconnectedPills() {
      Array.from(activeRecords).forEach((record) => {
        if (!record.hostEl.isConnected) {
          removePillRecord(record);
        }
      });
    }

    function clearFallbackPills() {
      Array.from(activeRecords).forEach((record) => {
        if (record.fromFallback) {
          removePillRecord(record);
        }
      });
    }

    function clearAllPills() {
      Array.from(activeRecords).forEach((record) => {
        removePillRecord(record);
      });
    }

    function applyTitlePrefix(project) {
      if (!shared.isValidRepoSlug(project)) {
        return;
      }
      activeTitleProject = project;
      const nextTitle = shared.formatPrefixedTitle(doc.title, project);
      if (doc.title !== nextTitle) {
        doc.title = nextTitle;
      }
    }

    function clearTitlePrefix() {
      if (activeTitleProject === null) {
        return;
      }
      const stripped = shared.stripTitlePrefix(doc.title, activeTitleProject);
      activeTitleProject = null;
      if (doc.title !== stripped) {
        doc.title = stripped;
      }
    }

    function scanPage() {
      pruneDisconnectedPills();

      if (win.location.pathname !== lastPathname) {
        lastPathname = win.location.pathname;
        lastPersistedStampKey = null;
        clearFallbackPills();
      }

      const threadId = adapter.getThreadId(win.location);
      const actionRows = adapter.findActionRows(doc);
      const liveStampedRows = new Set();
      const detectedStamps = [];

      for (let i = 0; i < actionRows.length; i += 1) {
        const row = actionRows[i];
        const container = adapter.findResponseContainer(row, actionRows);
        const text =
          container && typeof container.textContent === "string" ? container.textContent : "";
        const rowStamp = shared.pickActiveStamp(shared.parseApexEyesStamps(text));
        if (rowStamp) {
          liveStampedRows.add(row);
          mountOrUpdatePill(row, rowStamp, false);
          detectedStamps.push(rowStamp);
        }
      }

      const pageStamp = shared.pickActiveStamp(detectedStamps);
      if (pageStamp) {
        clearFallbackPills();
        Array.from(activeRecords).forEach((record) => {
          if (!liveStampedRows.has(record.actionRow)) {
            removePillRecord(record);
          }
        });
        if (threadId && threadStore) {
          const stampKey = `${threadId}\0${pageStamp.project}\0${pageStamp.branch}`;
          if (stampKey !== lastPersistedStampKey) {
            threadStore.set(threadId, pageStamp);
            lastPersistedStampKey = stampKey;
          }
        }
        applyTitlePrefix(pageStamp.project);
        return;
      }

      if (threadId && threadStore) {
        const stored = threadStore.get(threadId);
        if (stored) {
          applyTitlePrefix(stored.project);
          const latestRow = actionRows.length > 0 ? actionRows[actionRows.length - 1] : null;
          Array.from(activeRecords).forEach((record) => {
            if (!record.fromFallback || record.actionRow !== latestRow) {
              removePillRecord(record);
            }
          });
          if (latestRow) {
            mountOrUpdatePill(latestRow, stored, true);
          }
          return;
        }
      }

      clearAllPills();
      clearTitlePrefix();
    }

    function cancelAllConfirmations() {
      activeRecords.forEach((record) => {
        record.controller.cancel();
      });
    }

    function syncTitlePrefix() {
      if (activeTitleProject !== null) {
        const expected = shared.formatPrefixedTitle(doc.title, activeTitleProject);
        if (doc.title !== expected) {
          doc.title = expected;
        }
      }
    }

    function getActiveRecords() {
      return Array.from(activeRecords);
    }

    function getPillRecord(actionRow) {
      return rowPills.get(actionRow) || null;
    }

    return {
      scanPage,
      cancelAllConfirmations,
      syncTitlePrefix,
      getActiveRecords,
      getPillRecord,
    };
  }

  const exported = Object.freeze({
    SCAN_DEBOUNCE_MS,
    ERROR_RESET_MS: shared.ERROR_RESET_MS,
    mapKillFailureStatus: shared.mapKillFailureStatus,
    createKillSwitchController: shared.createKillSwitchController,
    createPageBadgeController,
  });

  if (globalScope && typeof globalScope === "object") {
    globalScope.ApexEyesContent = exported;
  }
  if (typeof module === "object" && module && module.exports) {
    module.exports = exported;
  }

  // Only bootstrap DOM listeners when executing inside a supported browser tab.
  if (typeof window === "undefined" || typeof document === "undefined" || !window.location) {
    return;
  }
  const adapter = adapters.resolveSiteAdapter(window.location.hostname);
  if (!adapter) {
    return;
  }

  const threadStore = shared.createThreadRepoStore(
    (() => {
      try {
        return window.localStorage;
      } catch (_err) {
        return null;
      }
    })()
  );

  let scanTimerId = null;

  function sendKillMessage() {
    return new Promise((resolve) => {
      if (
        typeof chrome === "undefined" ||
        !chrome.runtime ||
        typeof chrome.runtime.sendMessage !== "function"
      ) {
        resolve({
          ok: false,
          code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
          error: "Extension messaging API unavailable.",
        });
        return;
      }
      try {
        chrome.runtime.sendMessage({ type: shared.MSG.KILL_FUNNEL }, (response) => {
          const lastErr = chrome.runtime.lastError;
          if (lastErr) {
            resolve({
              ok: false,
              code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
              error: lastErr.message || "Extension service worker unreachable.",
            });
            return;
          }
          resolve(
            response || {
              ok: false,
              code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
              error: "Empty response from extension service worker.",
            }
          );
        });
      } catch (_err) {
        resolve({
          ok: false,
          code: shared.KILL_ERROR_CODES.NETWORK_ERROR,
          error: "Failed to dispatch shutdown message.",
        });
      }
    });
  }

  const pageController = createPageBadgeController({
    adapter,
    doc: document,
    win: window,
    threadStore,
    sendKill: sendKillMessage,
  });

  function scheduleScan() {
    if (scanTimerId !== null) {
      return;
    }
    scanTimerId = setTimeout(() => {
      scanTimerId = null;
      pageController.scanPage();
    }, SCAN_DEBOUNCE_MS);
  }

  function isBadgeOnlyMutation(mutation) {
    if (mutation.target && typeof mutation.target.closest === "function") {
      if (mutation.target.closest(`[${adapters.BADGE_ATTR}]`)) {
        return true;
      }
    }
    if (mutation.type === "childList") {
      const nodes = [...mutation.addedNodes, ...mutation.removedNodes];
      if (
        nodes.length > 0 &&
        nodes.every(
          (node) =>
            node &&
            node.nodeType === 1 &&
            typeof node.getAttribute === "function" &&
            node.getAttribute(adapters.BADGE_ATTR) !== null
        )
      ) {
        return true;
      }
    }
    return false;
  }

  const domObserver = new MutationObserver((mutations) => {
    for (let i = 0; i < mutations.length; i += 1) {
      if (!isBadgeOnlyMutation(mutations[i])) {
        scheduleScan();
        return;
      }
    }
  });

  if (document.body) {
    domObserver.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }

  const headTarget = document.querySelector("title") || document.head;
  if (headTarget) {
    const titleObserver = new MutationObserver(() => {
      pageController.syncTitlePrefix();
    });
    titleObserver.observe(headTarget, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }

  window.addEventListener("popstate", scheduleScan);
  window.addEventListener("hashchange", scheduleScan);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      pageController.cancelAllConfirmations();
    }
  });

  pageController.scanPage();
})(typeof globalThis !== "undefined" ? globalThis : self);
