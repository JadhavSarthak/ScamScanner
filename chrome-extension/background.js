// background.js — MV3 Service Worker
// Uses importScripts to load shared/ modules (which attach to globalThis).
// All settings, defaults, and helpers are single-source via globalThis.ScamScannerConfig
// and globalThis.ScamScannerInterventions.

importScripts("shared/config.js", "shared/interventions.js");

// -- global defaults (initialised once, read from chrome.storage.local on each use) --
const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const DEFAULT_PORTAL_BASE = "http://localhost:3000";

// -- onInstalled: settings + reporterId, contextMenus inside --
chrome.runtime.onInstalled.addListener((details) => {
  // Only handle "install" and "update" reasons (check details.reason === "install")
  if (details && details.reason === "install") {
    // Preserve/reporterId only if missing
    chrome.storage.local.get(["reporterId"], (res) => {
      if (!res.reporterId) {
        const rid = "ext_" + crypto.randomUUID().slice(0, 12);
        chrome.storage.local.set({ reporterId: rid });
      }
    });
    // Initialise settings defaults if missing (single-source)
    chrome.storage.local.get(["settings"], (res) => {
      if (!res.settings) {
        chrome.storage.local.set({ settings: JSON.stringify(globalThis.ScamScannerConfig.DEFAULTS) });
      }
    });
    // Context menus: remove all first, then create fresh (avoids duplicate ID errors on wakeups)
    chrome.contextMenus.removeAll(() => {
      if (chrome.runtime.lastError) return;
      chrome.contextMenus.create({
        id: "scan-link",
        title: "Scan with ScamScanner UPI Firewall",
        contexts: ["link", "image", "selection"]
      });
      chrome.contextMenus.create({
        id: "scan-qr",
        title: "Scan QR Code with ScamScanner",
        contexts: ["image"]
      });
    });
  }
});

// -- per-tab scan ledger: tabId → { [transaction_id]: finding } — cleared on tab removal / navigation --
const tabScanLedger = {};

// Which tab should pages without a real browsing tab (full-screen mode) talk to?
let lastScannedTabId = null; // tab that produced findings most recently
let lastWebTabId = null;     // last non-extension tab the user was on

function rememberWebTab(tabId) {
  if (!tabId) return;
  chrome.tabs.get(tabId)
    .then((tab) => {
      if (tab && tab.url && !String(tab.url).startsWith("chrome-extension://")) {
        lastWebTabId = tabId;
      }
    })
    .catch(() => {});
}

chrome.tabs.onActivated.addListener((activeInfo) => rememberWebTab(activeInfo.tabId));

function saveTabFinding(tabId, finding) {
  if (!tabId || !finding || !finding.transaction_id) return;
  if (!tabScanLedger[tabId]) tabScanLedger[tabId] = {};
  tabScanLedger[tabId][finding.transaction_id] = finding;
  lastScannedTabId = tabId;
  lastWebTabId = tabId;
  pushScanHistory(finding);
}

// Bounded activity log (last 12 scans) so the home page can show recent
// activity without re-querying every tab. Stored locally, never synced.
const SCAN_HISTORY_MAX = 12;

function pushScanHistory(finding) {
  const fields = (finding.parsed_upi && finding.parsed_upi.fields) || {};
  const entry = {
    vpa: fields.pa || "",
    tier: finding.tier || "OFFLINE_LOCAL_CHECK",
    risk_score: typeof finding.risk_score === "number" ? finding.risk_score : null,
    uri: finding.upi_uri || "",
    at: finding.analyzed_at || new Date().toISOString()
  };

  chrome.storage.local.get("scanHistory")
    .then((stored) => {
      const history = (stored && stored.scanHistory) || [];
      const next = [entry].concat(
        history.filter((h) => !(h && h.uri && h.uri === entry.uri && h.vpa === entry.vpa))
      ).slice(0, SCAN_HISTORY_MAX);
      return chrome.storage.local.set({ scanHistory: next });
    })
    .catch(() => { /* storage unavailable — history is a nicety, not critical */ });
}

// Always hand back an array — callers (popup / tab page) render lists.
function tabFindings(tabId) {
  const value = tabScanLedger[tabId];
  if (!value) return [];
  if (Array.isArray(value)) return value;
  if (value.tier || value.transaction_id) return [value]; // legacy single-finding shape
  return Object.values(value);
}

// -- broadcast a finished analysis: to the tab (page UI) and to open extension pages --
function broadcastFinding(finding, tabId) {
  if (tabId) {
    chrome.tabs.sendMessage(tabId, { type: "ANALYZE_RESULT", finding }).catch(() => {});
  }
  chrome.runtime.sendMessage({ type: "ANALYZE_RESULT", finding, tabId: tabId || null }).catch(() => {});
}

// -- TTL response cache (5s with demo overrides, 30s otherwise) --
const responseCache = new Map();
const RESPONSE_CACHE_MAX = 200;

function cacheGet(key, ttlMs) {
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > ttlMs) {
    responseCache.delete(key);
    return null;
  }
  return entry.finding;
}

function cacheSet(key, finding) {
  responseCache.set(key, { finding, timestamp: Date.now() });
  if (responseCache.size > RESPONSE_CACHE_MAX) {
    responseCache.delete(responseCache.keys().next().value); // FIFO eviction
  }
}

// -- toolbar badge update — red / amber / green —
function updateToolbarBadge(tabId) {
  return chrome.tabs.get(tabId).then((tab) => {
    if (!tab || !tab.id) return;
    const findings = tabScanLedger[tab.id] || {};
    const hasHigh = Object.values(findings).some(f => f.tier === "HIGH_BLOCK_ESCROW");
    const hasMedium = Object.values(findings).some(f => f.tier === "MEDIUM_PAUSE_30S");
    const hasLow = Object.values(findings).some(f => f.tier === "LOW_SAFE_HANDOFF");

    if (hasHigh) {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#DC2626" });
    } else if (hasMedium) {
      chrome.action.setBadgeText({ tabId, text: "30" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#D97706" });
    } else if (hasLow) {
      chrome.action.setBadgeText({ tabId, text: "✓" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#16A34A" });
    } else {
      chrome.action.setBadgeText({ tabId, text: "" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#00000000" });
    }
  }).catch(() => {
    // tab already closed — nothing to badge
  });
}

// -- clear tab ledger on tab removal / top-level navigation --
chrome.tabs.onRemoved.addListener((tabId) => {
  delete tabScanLedger[tabId];
});
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    // top-level navigation clears the ledger for that tab
    delete tabScanLedger[tabId];
    updateToolbarBadge(tabId).catch(() => {});
  }
});

// -- read apiBaseUrl + apiKey from chrome.storage.local (single source) --
function getApiConfig() {
  return chrome.storage.local.get(["apiBaseUrl", "apiKey"]).then((res) => {
    const apiBase = res.apiBaseUrl || DEFAULT_API_BASE;
    const apiKey = res.apiKey || "";
    return { apiBase, apiKey };
  });
}

// -- central API helper: read apiBaseUrl + apiKey from storage, build URL via new URL() —
// Never use chrome.extension.getURL (removed in MV3). 4500ms AbortController timeout.
// Attach X-API-Key header only when apiKey is non-empty. Safely parse JSON.
function apiFetch(path, options = {}) {
  return getApiConfig().then(({ apiBase, apiKey }) => {
    const url = new URL(path, apiBase).href; // MV3-compliant URL construction

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4500);

    const fetchOptions = {
      method: options.method || "GET",
      headers: {
        "Content-Type": "application/json",
        ...(apiKey && { "X-API-Key": apiKey }) // only attach when non-empty
      },
      signal: controller.signal
    };

    if (options.body) {
      fetchOptions.body = JSON.stringify(options.body);
    }

    return fetch(url, fetchOptions)
      .then(async (response) => {
        clearTimeout(timeoutId);
        // Safely parse JSON — handle non-JSON / empty responses
        let data;
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
          data = await response.json();
        } else {
          // try text, fallback to empty object
          const text = await response.text();
          data = text ? JSON.parse(text) : {};
        }
        return {
          ok: response.ok,
          status: response.status,
          data,
          error: response.ok ? null : { message: data.detail || "API Error", status: response.status }
        };
      })
      .catch((err) => {
        clearTimeout(timeoutId);
        return {
          ok: false,
          status: 0,
          data: null,
          error: { message: err.message || "Network error" }
        };
      });
  });
}

// -- cross-origin QR image proxy: fetch, validate, convert Uint8Array → base64 in chunks --
function fetchImageDataUrl(imgUrl) {
  if (!imgUrl || !(imgUrl.startsWith("http://") || imgUrl.startsWith("https://"))) {
    return Promise.resolve({ ok: false, error: "Invalid URL scheme" });
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 4000);

  return fetch(imgUrl, {
    method: "GET",
    signal: controller.signal,
    headers: { Accept: "image/*" }
  })
    .then((response) => {
      clearTimeout(timeoutId);
      const contentType = response.headers.get("content-type") || ""; // CRITICAL: BEFORE arrayBuffer()
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (!contentType.startsWith("image/")) throw new Error("Not an image");
      const ab = response.arrayBuffer();
      return ab.then((buffer) => {
        // enforce max 3 MB
        if (buffer.byteLength > 3 * 1024 * 1024) throw new Error("Image too large");
        // Convert Uint8Array to binary string in 0x8000-byte chunks (NO spread operator!)
        const bytes = new Uint8Array(buffer);
        let binary = "";
        const chunkSize = 8192; // 0x8000 = 32768, using 8192 for safety
        for (let i = 0; i < bytes.length; i += chunkSize) {
          const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
          for (let j = 0; j < chunk.length; j++) {
            binary += String.fromCharCode(chunk[j]);
          }
        }
        const base64 = btoa(binary);
        return { ok: true, dataUrl: `data:${contentType};base64,${base64}` };
      });
    })
    .catch((err) => {
      clearTimeout(timeoutId);
      return { ok: false, error: err.message };
    });
}

// -- offline pre-check: when the backend is unreachable, still flag COLLECT /
//    MANDATE / malformed URIs locally instead of silently passing them through.
//    Clearly labelled offline: no ML, no reputation lookup, no Gemini.
function localOfflineFinding(upi_uri, intent_source) {
  const isUri = /^upi:\/\//i.test(String(upi_uri || ""));
  let params = {};
  if (isUri && String(upi_uri).includes("?")) {
    try {
      params = Object.fromEntries(new URLSearchParams(String(upi_uri).split("?")[1]));
    } catch (e) { params = {}; }
  }

  const pa = params.pa || (isUri ? "" : String(upi_uri || "").trim());
  const intent = /collect/i.test(upi_uri) ? "COLLECT" : /mandate/i.test(upi_uri) ? "MANDATE" : "PAY";
  const suspicious = intent !== "PAY" || !pa;

  const tierInfo = globalThis.ScamScannerInterventions.mapInterventionTier(
    suspicious ? 0.8 : 0.1,
    suspicious ? "CRITICAL" : "LOW",
    suspicious ? "BLOCK" : "ALLOW",
    false
  );

  return {
    transaction_id: "LOCAL_" + Date.now(),
    upi_uri: upi_uri,
    intent_source: intent_source,
    offline: true,
    risk_score: suspicious ? 0.8 : 0.1,
    risk_level: suspicious ? "CRITICAL" : "LOW",
    firewall_decision: suspicious ? "BLOCK" : "ALLOW",
    triggered_rules: suspicious ? ["OFFLINE_LOCAL_" + intent] : [],
    explanations: ["Backend unreachable — local pre-check only (no ML, reputation or Gemini lookup)."],
    ml_prediction: { status: "SKIPPED_OFFLINE", model_available: false, missing_features: [] },
    explanation_status: "DISABLED",
    parsed_upi: {
      is_valid: isUri,
      intent_type: intent,
      fields: {
        pa: pa || null,
        raw_pa: pa || null,
        pn: params.pn || null,
        am: params.am !== undefined ? Number(params.am) : null,
        cu: params.cu || null
      },
      pn_trusted: false,
      warnings: suspicious ? ["OFFLINE_LOCAL_CHECK"] : [],
      original_uri: upi_uri
    },
    vpa_validation: null,
    brand_analysis: null,
    reputation: null,
    transaction_intelligence: null,
    gemini_intelligence: null,
    latency_ms: 0,
    analyzed_at: new Date().toISOString(),
    tier: tierInfo.tier
  };
}

// -- chrome.runtime.onMessage handlers (MV3, return true when replying asynchronously) --
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // IMPORTANT: return true when we plan to call sendResponse later (async)

  // HEALTH_CHECK -> GET /api/v1/health
  if (message.type === "HEALTH_CHECK") {
    apiFetch("/api/v1/health", { method: "GET" })
      .then((result) => {
        if (sendResponse) sendResponse(result);
      });
    return true; // async reply
  }

  // ANALYZE_UPI -> checks TTL cache, calls POST /api/v1/analyze, saves finding, badge, SHAP poll
  if (message.type === "ANALYZE_UPI") {
    const { upi_uri, intent_source, demoOverrides } = message;
    // The tab the scan belongs to: explicit tabId, else the tab that sent the message.
    const tabId = message.tabId || (sender && sender.tab ? sender.tab.id : null);
    // TTL cache key: `${upi_uri}|${intent_source}|${cacheSig}`
    const cacheSig = upi_uri + "|" + intent_source + "|" + (demoOverrides ? JSON.stringify(demoOverrides) : "");
    const cacheTTL = (demoOverrides && demoOverrides.enabled) ? 5000 : 30000;

    // Check cache
    const cachedFinding = cacheGet(cacheSig, cacheTTL);
    if (cachedFinding) {
      // update badge + tab ledger from cache
      if (tabId) {
        saveTabFinding(tabId, cachedFinding);
        updateToolbarBadge(tabId);
        // if explanation_status === "PENDING", trigger SHAP poll from cached state
        if (cachedFinding.explanation_status === "PENDING" && cachedFinding.transaction_id) {
          chrome.tabs.sendMessage(tabId, {
            type: "SHAP_POLL_START",
            tx_id: cachedFinding.transaction_id
          }).catch(() => {});
        }
      }
      if (sendResponse) sendResponse({ cached: true, finding: cachedFinding });
      return true;
    }

    // Not in cache — call POST /api/v1/analyze
    // Only attach demoOverrides fields when enabled === true; otherwise send null/omit
    const analyzeBody = { upi_uri, transaction_id: "EXT_AUTO_" + Date.now() };

    if (demoOverrides && demoOverrides.enabled) {
      // attach override fields
      if (demoOverrides.amount !== undefined && demoOverrides.amount !== "") analyzeBody.amount = demoOverrides.amount;
      if (demoOverrides.is_new_vpa !== undefined) analyzeBody.is_new_vpa = demoOverrides.is_new_vpa;
      if (demoOverrides.sim_changed_24h !== undefined) analyzeBody.sim_changed_24h = demoOverrides.sim_changed_24h;
      if (demoOverrides.is_new_device !== undefined) analyzeBody.is_new_device = demoOverrides.is_new_device;
      if (demoOverrides.is_odd_hour !== undefined) analyzeBody.is_odd_hour = demoOverrides.is_odd_hour;
    } else {
      // during normal browsing: send only real fields (upi_uri is enough; others null/omitted)
      analyzeBody.is_new_vpa = null;
      analyzeBody.sim_changed_24h = null;
      analyzeBody.is_new_device = null;
      analyzeBody.is_odd_hour = null;
      analyzeBody.amount = null;
    }

    return apiFetch("/api/v1/analyze", {
      method: "POST",
      body: analyzeBody
    }).then((result) => {
      if (!result.ok) {
        // status 0 = network/timeout — fall back to the local pre-check
        if (result.status === 0) {
          const offlineFinding = localOfflineFinding(upi_uri, intent_source);
          cacheSet(cacheSig, offlineFinding);
          if (tabId) {
            saveTabFinding(tabId, offlineFinding);
            updateToolbarBadge(tabId);
          }
          broadcastFinding(offlineFinding, tabId);
          if (sendResponse) sendResponse({ cached: false, offline: true, finding: offlineFinding });
          return true;
        }
        if (sendResponse) sendResponse(result);
        return true;
      }
      const data = result.data;

      // Save to TTL cache
      const finding = {
        transaction_id: data.transaction_id,
        upi_uri: upi_uri,
        intent_source: intent_source,
        risk_score: data.risk_score,
        risk_level: data.risk_level,
        firewall_decision: data.firewall_decision,
        triggered_rules: data.triggered_rules || [],
        explanations: data.explanations || [],
        ml_prediction: data.ml_prediction,
        explanation_status: data.explanation_status,
        parsed_upi: data.parsed_upi,
        vpa_validation: data.vpa_validation,
        brand_analysis: data.brand_analysis,
        reputation: data.reputation,
        transaction_intelligence: data.transaction_intelligence,
        gemini_intelligence: data.gemini_intelligence,
        latency_ms: data.latency_ms,
        analyzed_at: data.analyzed_at,
        tier: (() => {
          if (data.firewall_decision === "BLOCK" || data.risk_level === "CRITICAL" || data.risk_score > 0.75) return "HIGH_BLOCK_ESCROW";
          if (data.firewall_decision === "WARN" || (data.risk_score >= 0.40 && data.risk_score <= 0.75)) return "MEDIUM_PAUSE_30S";
          if (data.firewall_decision === "ALLOW" && data.risk_score < 0.40) return "LOW_SAFE_HANDOFF";
          return "OFFLINE_LOCAL_CHECK";
        })()
      };
      cacheSet(cacheSig, finding);

      // save to tab ledger + update badge
      if (tabId) {
        saveTabFinding(tabId, finding);
        updateToolbarBadge(tabId);
      }

      // tell the page and any open extension page that a scan finished
      broadcastFinding(finding, tabId);

      // trigger async SHAP polling when explanation_status === "PENDING"
      if (data.explanation_status === "PENDING" && tabId) {
        chrome.tabs.sendMessage(tabId, { type: "SHAP_POLL_START", tx_id: data.transaction_id }).catch(() => {});
      }

      if (sendResponse) sendResponse({ cached: false, finding });
      return true;
    });
  }

  // FETCH_SHAP -> GET /api/v1/intelligence/shap/{tx_id} with backoff (300/800/1500/2500ms)
  if (message.type === "FETCH_SHAP") {
    const { tx_id } = message;
    const delays = [0, 300, 800, 1500, 2500];
    const maxAttempts = delays.length;

    const attempt = (n) => {
      setTimeout(() => {
        apiFetch(`/api/v1/intelligence/shap/${tx_id}`, { method: "GET" })
          .then((result) => {
            const ready = result.ok && result.data && Array.isArray(result.data.top_features);
            if (ready) {
              if (sendResponse) sendResponse(result);
            } else if (n + 1 >= maxAttempts) {
              if (sendResponse) {
                sendResponse({ ok: false, status: result.status || 404, data: null, error: "SHAP explanation not ready" });
              }
            } else {
              attempt(n + 1);
            }
          })
          .catch((e) => {
            if (sendResponse) sendResponse({ ok: false, status: 0, data: null, error: e.message });
          });
      }, delays[n]);
    };

    attempt(0);
    return true; // async
  }

  // SUBMIT_REPORT -> POST /api/v1/threat-intelligence/reports (include stored stable reporterId, strip query strings from page_origin)
  if (message.type === "SUBMIT_REPORT") {
    const { vpa, scam_category, description, transaction_ref, evidence_metadata } = message;
    // stable reporterId from storage, generated on install
    const defaultReporterId = "ext_" + crypto.randomUUID().slice(0, 12);

    // strip query strings/fragments from page_origin (privacy)
    let pageOrigin = "";
    if (evidence_metadata && evidence_metadata.page_origin) {
      try {
        const p = new URL(evidence_metadata.page_origin);
        pageOrigin = p.origin + p.pathname; // origin + pathname only
      } catch (e) {
        pageOrigin = String(evidence_metadata.page_origin).split(/[?#]/)[0];
      }
    }

    const reportBody = {
      vpa,
      scam_category,
      description,
      transaction_ref,
      reporter_id: evidence_metadata && evidence_metadata.reporter_id ? evidence_metadata.reporter_id : defaultReporterId,
      evidence_metadata: {
        source: evidence_metadata && evidence_metadata.source || "chrome_extension",
        page_origin: pageOrigin,
        intent_type: evidence_metadata && evidence_metadata.intent_type || "UNKNOWN",
        risk_score: evidence_metadata && evidence_metadata.risk_score,
        risk_level: evidence_metadata && evidence_metadata.risk_level,
        triggered_rules: evidence_metadata && evidence_metadata.triggered_rules || [],
        matched_brand: evidence_metadata && evidence_metadata.matched_brand
      }
    };

    return apiFetch("/api/v1/threat-intelligence/reports", {
      method: "POST",
      body: reportBody
    }).then((result) => {
      if (sendResponse) sendResponse(result);
      return true;
    });
  }

  // FETCH_THREAT_FEED -> GET /api/v1/threat-intelligence/feed?limit=15
  if (message.type === "FETCH_THREAT_FEED") {
    return apiFetch("/api/v1/threat-intelligence/feed?limit=15", { method: "GET" })
      .then((result) => {
        if (sendResponse) sendResponse(result);
      });
    return true; // async
  }

  // LOOKUP_THREAT -> GET /api/v1/threat-intelligence/lookup/{vpa}
  if (message.type === "LOOKUP_THREAT") {
    const { vpa } = message;
    return apiFetch(`/api/v1/threat-intelligence/lookup/${vpa}`, { method: "GET" })
      .then((result) => {
        if (sendResponse) sendResponse(result);
      });
    return true; // async
  }

  // FETCH_IMAGE_DATA_URL -> calls fixed fetchImageDataUrl
  if (message.type === "FETCH_IMAGE_DATA_URL") {
    const { imgUrl } = message;
    return fetchImageDataUrl(imgUrl).then((result) => {
      if (sendResponse) sendResponse(result);
    });
    return true; // async
  }

  // GET_SCAN_CONTEXT -> which tab pages should read/scan when the caller is
  // itself an extension page (full-screen mode has no browsing tab of its own)
  if (message.type === "GET_SCAN_CONTEXT") {
    if (sendResponse) sendResponse({ tabId: lastScannedTabId || lastWebTabId || null });
    return true;
  }

  // GET_TAB_FINDINGS -> always an array of findings for that tab
  if (message.type === "GET_TAB_FINDINGS") {
    const findings = tabFindings(message.tabId);
    if (sendResponse) sendResponse({ findings });
    return true; // async
  }

  // SHOW_REPORT_FORM -> "Report to Forum" clicked inside a page overlay:
  // open the extension's report page with the payee VPA pre-filled.
  if (message.type === "SHOW_REPORT_FORM") {
    const vpa = message.vpa || "";
    const url = chrome.runtime.getURL("feed.html") + (vpa ? "?vpa=" + encodeURIComponent(vpa) : "");
    chrome.tabs.create({ url }).catch(() => {});
    if (sendResponse) sendResponse({ ok: true });
    return true;
  }

  // INVALIDATE_CACHE -> clears responseCache and tabScanLedger[tabId]
  if (message.type === "INVALIDATE_CACHE") {
    responseCache.clear();
    if (message.tabId) {
      delete tabScanLedger[message.tabId];
      updateToolbarBadge(message.tabId).catch(() => {});
    }
    if (sendResponse) sendResponse({ ok: true });
    return true; // async
  }

  // GET_SETTINGS / SAVE_SETTINGS -> read/write chrome.storage.local
  if (message.type === "GET_SETTINGS") {
    return chrome.storage.local.get(null).then((res) => {
      if (sendResponse) sendResponse(res);
    });
    return true; // async
  }

  if (message.type === "SAVE_SETTINGS") {
    return chrome.storage.local.set(message.settings).then(() => {
      if (sendResponse) sendResponse({ ok: true });
    });
    return true; // async
  }

  // Default: if we didn't handle the message type
  if (sendResponse) sendResponse({ error: "unknown message type" });
  return true; // keep channel open (we always reply async)
});

// -- per-tab scan ledger cleanup on full navigation --
// Already handled via chrome.tabs.onUpdated status="loading" above.

// Expose global config for content scripts / popup
globalThis.ScamScannerConfig = globalThis.ScamScannerConfig || {
  DEFAULTS: {
    apiBaseUrl: "http://127.0.0.1:8000",
    portalBaseUrl: "http://localhost:3000",
    apiKey: ""
  },
  INTENT_SOURCE_MAPPER: {
    "web.whatsapp.com": "whatsapp_web",
    "web.telegram.org": "telegram_web",
    "mail.google.com": "email_webmail",
    "outlook.live.com": "email_webmail",
    "outlook.office.com": "email_webmail",
    "mail.yahoo.com": "email_webmail",
    "mail.proton.me": "email_webmail",
    "mail.googlemail.com": "email_webmail"
  },
  getIntentSource: function() { const h = typeof window !== 'undefined' ? window.location.hostname : ''; return globalThis.ScamScannerConfig.INTENT_SOURCE_MAPPER[h] || "chrome_dom"; }
};