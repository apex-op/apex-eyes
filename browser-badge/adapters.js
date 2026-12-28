(function initApexEyesAdapters(globalScope) {
  "use strict";

  const BADGE_ATTR = "data-apex-eyes-badge";

  function isRootBoundary(el) {
    if (!el) {
      return true;
    }
    const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
    if (tag === "BODY" || tag === "HTML" || tag === "MAIN") {
      return true;
    }
    if (typeof el.getAttribute === "function" && el.getAttribute("role") === "main") {
      return true;
    }
    return false;
  }

  function isInsideBadge(el) {
    let cur = el;
    while (cur) {
      if (typeof cur.getAttribute === "function" && cur.getAttribute(BADGE_ATTR) !== null) {
        return true;
      }
      cur = cur.parentElement || null;
    }
    return false;
  }

  function containsElement(ancestor, descendant) {
    if (!ancestor || !descendant) {
      return false;
    }
    if (ancestor === descendant) {
      return true;
    }
    if (typeof ancestor.contains === "function") {
      return Boolean(ancestor.contains(descendant));
    }
    let cur = descendant.parentElement || null;
    while (cur) {
      if (cur === ancestor) {
        return true;
      }
      cur = cur.parentElement || null;
    }
    return false;
  }

  function findSharedParentWithDepth(elA, elB, maxDepth) {
    const limit = Number.isInteger(maxDepth) && maxDepth > 0 ? maxDepth : 6;
    if (!elA || !elB) {
      return null;
    }
    const ancestors = new Map();
    let curA = elA.parentElement || null;
    let depthA = 1;
    while (curA && depthA <= limit && !isRootBoundary(curA)) {
      ancestors.set(curA, depthA);
      curA = curA.parentElement || null;
      depthA += 1;
    }
    let curB = elB.parentElement || null;
    let depthB = 1;
    while (curB && depthB <= limit && !isRootBoundary(curB)) {
      if (ancestors.has(curB)) {
        return { element: curB, depth: ancestors.get(curB) + depthB };
      }
      curB = curB.parentElement || null;
      depthB += 1;
    }
    return null;
  }

  function findSharedParent(elA, elB, maxDepth) {
    const match = findSharedParentWithDepth(elA, elB, maxDepth);
    return match ? match.element : null;
  }

  function findUniqueTurnContainer(actionRow, allActionRows, maxDepth) {
    const limit = Number.isInteger(maxDepth) && maxDepth > 0 ? maxDepth : 10;
    if (!actionRow) {
      return null;
    }
    const others = Array.isArray(allActionRows)
      ? allActionRows.filter((row) => row && row !== actionRow)
      : [];
    let best = actionRow;
    let cur = actionRow.parentElement || null;
    let depth = 0;
    while (cur && depth < limit && !isRootBoundary(cur)) {
      let containsOther = false;
      for (let i = 0; i < others.length; i += 1) {
        if (containsElement(cur, others[i])) {
          containsOther = true;
          break;
        }
      }
      if (containsOther) {
        break;
      }
      best = cur;
      cur = cur.parentElement || null;
      depth += 1;
    }
    return best;
  }

  function queryAll(root, selector) {
    if (!root || typeof root.querySelectorAll !== "function") {
      return [];
    }
    try {
      return Array.from(root.querySelectorAll(selector)).filter((el) => !isInsideBadge(el));
    } catch (_err) {
      return [];
    }
  }

  function dedupeElements(elements) {
    const seen = new Set();
    const out = [];
    for (let i = 0; i < elements.length; i += 1) {
      const el = elements[i];
      if (!el || seen.has(el) || isInsideBadge(el) || isRootBoundary(el)) {
        continue;
      }
      seen.add(el);
      out.push(el);
    }
    return out;
  }

  function pruneNestedRows(elements) {
    return elements.filter(
      (candidate) =>
        !elements.some((other) => other !== candidate && containsElement(other, candidate))
    );
  }

  function pairActionButtons(primaryButtons, companionButtons, maxDepth) {
    const rows = [];
    const matchedCompanions = new Set();
    for (let i = 0; i < primaryButtons.length; i += 1) {
      const primary = primaryButtons[i];
      let bestShared = null;
      let bestCompanion = null;
      let bestDepth = Infinity;
      for (let j = 0; j < companionButtons.length; j += 1) {
        const companion = companionButtons[j];
        if (companion === primary || matchedCompanions.has(companion)) {
          continue;
        }
        const match = findSharedParentWithDepth(primary, companion, maxDepth);
        if (!match || match.depth >= bestDepth) {
          continue;
        }
        // Never cross-pair across turns: an action row must not contain another primary button.
        const containsOtherPrimary = primaryButtons.some(
          (other) => other !== primary && containsElement(match.element, other)
        );
        if (containsOtherPrimary) {
          continue;
        }
        bestShared = match.element;
        bestCompanion = companion;
        bestDepth = match.depth;
      }
      if (bestShared) {
        rows.push(bestShared);
        matchedCompanions.add(bestCompanion);
      } else if (primary.parentElement && !isRootBoundary(primary.parentElement)) {
        rows.push(primary.parentElement);
      }
    }
    for (let j = 0; j < companionButtons.length; j += 1) {
      const companion = companionButtons[j];
      if (matchedCompanions.has(companion)) {
        continue;
      }
      if (rows.some((row) => containsElement(row, companion))) {
        continue;
      }
      if (companion.parentElement && !isRootBoundary(companion.parentElement)) {
        rows.push(companion.parentElement);
      }
    }
    return pruneNestedRows(dedupeElements(rows));
  }

  function findActionRowsByAriaFallback(root, copyPattern, companionPattern) {
    const buttons = queryAll(root, "button[aria-label]");
    const copyButtons = [];
    const companionButtons = [];
    for (let i = 0; i < buttons.length; i += 1) {
      const btn = buttons[i];
      const label = typeof btn.getAttribute === "function" ? btn.getAttribute("aria-label") || "" : "";
      if (copyPattern.test(label)) {
        copyButtons.push(btn);
      } else if (companionPattern.test(label)) {
        companionButtons.push(btn);
      }
    }
    const rows = [];
    const matchedCompanions = new Set();
    for (let i = 0; i < copyButtons.length; i += 1) {
      const copyBtn = copyButtons[i];
      let bestShared = null;
      let bestCompanion = null;
      let bestDepth = Infinity;
      for (let j = 0; j < companionButtons.length; j += 1) {
        const companion = companionButtons[j];
        if (matchedCompanions.has(companion)) {
          continue;
        }
        const match = findSharedParentWithDepth(copyBtn, companion, 4);
        if (!match || match.depth >= bestDepth) {
          continue;
        }
        const containsOtherCopy = copyButtons.some(
          (other) => other !== copyBtn && containsElement(match.element, other)
        );
        if (containsOtherCopy) {
          continue;
        }
        bestShared = match.element;
        bestCompanion = companion;
        bestDepth = match.depth;
      }
      if (bestShared) {
        rows.push(bestShared);
        matchedCompanions.add(bestCompanion);
      }
    }
    return pruneNestedRows(dedupeElements(rows));
  }

  function createDeclarativeAdapter(config) {
    return Object.freeze({
      id: config.id,
      hostnames: Object.freeze([...config.hostnames]),
      getThreadId(loc) {
        const pathname = loc && typeof loc.pathname === "string" ? loc.pathname : "";
        for (let i = 0; i < config.threadPatterns.length; i += 1) {
          const match = config.threadPatterns[i].exec(pathname);
          if (match && match[1]) {
            return `${config.id}:${match[1]}`;
          }
        }
        return null;
      },
      findActionRows(root) {
        const primaryButtons = queryAll(root, config.primarySelector);
        const companionButtons = config.companionSelector
          ? queryAll(root, config.companionSelector)
          : [];
        if (primaryButtons.length > 0 || companionButtons.length > 0) {
          return pairActionButtons(primaryButtons, companionButtons, 4);
        }
        return findActionRowsByAriaFallback(root, config.ariaCopyPattern, config.ariaCompanionPattern);
      },
      findResponseContainer(actionRow, allActionRows) {
        if (config.preferArticle && actionRow && typeof actionRow.closest === "function") {
          const article = actionRow.closest("article");
          if (article && !isRootBoundary(article)) {
            const others = Array.isArray(allActionRows)
              ? allActionRows.filter((row) => row && row !== actionRow)
              : [];
            const containsOther = others.some((row) => containsElement(article, row));
            if (!containsOther) {
              return article;
            }
          }
        }
        return findUniqueTurnContainer(actionRow, allActionRows, 10);
      },
    });
  }

  const SITE_ADAPTERS = Object.freeze([
    createDeclarativeAdapter({
      id: "gemini",
      hostnames: ["gemini.google.com"],
      threadPatterns: [
        /^(?:\/u\/\d+)?\/app\/([A-Za-z0-9_-]+)(?:\/|$)/,
        /^(?:\/u\/\d+)?\/gem\/[A-Za-z0-9_-]+\/([A-Za-z0-9_-]+)(?:\/|$)/,
      ],
      // Verified semantic anchors from aa/DECISIONS.md #9 (no obfuscated StyleX classes).
      primarySelector: 'button[data-testid="response-copy-button"]',
      companionSelector: 'button[data-testid="response-regenerate-button"]',
      ariaCopyPattern: /\bcopy\b/i,
      ariaCompanionPattern: /\b(regenerate|redo|retry|good response|bad response|more)\b/i,
      preferArticle: false,
    }),
    createDeclarativeAdapter({
      id: "claude",
      hostnames: ["claude.ai"],
      threadPatterns: [/^\/chat\/([A-Za-z0-9_-]+)(?:\/|$)/],
      primarySelector: 'button[data-testid="action-bar-copy"]',
      companionSelector: 'button[data-testid="action-bar-retry"]',
      ariaCopyPattern: /\bcopy\b/i,
      ariaCompanionPattern: /\b(retry|regenerate|thumbs up|thumbs down|good response|bad response|more)\b/i,
      preferArticle: false,
    }),
    createDeclarativeAdapter({
      id: "chatgpt",
      hostnames: ["chatgpt.com"],
      threadPatterns: [/^(?:\/g\/[^/]+)?\/c\/([A-Za-z0-9_-]+)(?:\/|$)/],
      primarySelector: 'button[data-testid="copy-turn-action-button"]',
      companionSelector:
        'button[data-testid="good-response-turn-action-button"], button[data-testid="bad-response-turn-action-button"]',
      ariaCopyPattern: /\bcopy\b/i,
      ariaCompanionPattern: /\b(good response|bad response|regenerate|read aloud|more)\b/i,
      preferArticle: true,
    }),
  ]);

  function resolveSiteAdapter(hostname) {
    if (typeof hostname !== "string" || hostname.length === 0) {
      return null;
    }
    const normalized = hostname.toLowerCase();
    for (let i = 0; i < SITE_ADAPTERS.length; i += 1) {
      if (SITE_ADAPTERS[i].hostnames.includes(normalized)) {
        return SITE_ADAPTERS[i];
      }
    }
    return null;
  }

  function isSupportedSenderUrl(urlString) {
    if (typeof urlString !== "string" || urlString.length === 0) {
      return false;
    }
    let parsed;
    try {
      parsed = new URL(urlString);
    } catch (_err) {
      return false;
    }
    if (parsed.protocol !== "https:") {
      return false;
    }
    return resolveSiteAdapter(parsed.hostname) !== null;
  }

  const exported = Object.freeze({
    BADGE_ATTR,
    SITE_ADAPTERS,
    findSharedParent,
    findUniqueTurnContainer,
    resolveSiteAdapter,
    isSupportedSenderUrl,
  });

  if (globalScope && typeof globalScope === "object") {
    globalScope.ApexEyesAdapters = exported;
  }
  if (typeof module === "object" && module && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
