// popup.js — page controller for EVERY ScamScanner extension page.
//
// Loaded by popup.html (home), tab.html, check.html, feed.html, settings.html
// and help.html. It dispatches on <html data-page="..."> and talks to the
// backend ONLY through chrome.runtime.sendMessage — background.js owns every
// API call, cache and credential.
//
// Message contracts (must match background.js):
//   HEALTH_CHECK        -> { ok, status, data, error }
//   GET_TAB_FINDINGS    -> { findings: Finding[] }
//   ANALYZE_UPI         -> { cached, finding }  |  { ok:false, status, error }
//   FETCH_THREAT_FEED   -> { ok, status, data: { items: [] } }
//   SUBMIT_REPORT       -> { ok, status, data, error }
//   FETCH_SHAP          -> { ok, status, data: { top_features, ... } }
//   RESCAN_TAB          -> sent to the tab's content script (not background)
//   ANALYZE_RESULT      -> broadcast to open pages when a scan finishes

const PAGE = document.documentElement.dataset.page || "home";

/* ==============================================================
   Helpers
   ============================================================== */

function $(id) {
  return document.getElementById(id);
}

/** Send a message to background.js; never throws, always resolves. */
function send(message) {
  return Promise.resolve()
    .then(() => chrome.runtime.sendMessage(message))
    .catch((err) => ({
      ok: false,
      status: 0,
      data: null,
      error: { message: (err && err.message) || "Extension error" }
    }));
}

function setText(id, text) {
  const node = $(id);
  if (node) node.textContent = text;
}

function setPill(healthy) {
  if (typeof window.updateStatus === "function") window.updateStatus(!!healthy);
}

function setMsg(id, text, kind) {
  const node = $(id);
  if (!node) return;
  node.textContent = text || "";
  node.className = "app-form-msg" + (kind ? " " + kind : "");
}

function emptyStateNode(text) {
  const wrap = document.createElement("div");
  wrap.className = "app-empty-state";

  const icon = document.createElement("div");
  icon.className = "app-empty-icon";
  icon.innerHTML =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">' +
    '<circle cx="9" cy="9" r="9"></circle><circle cx="20" cy="20" r="9"></circle>' +
    '<path d="M5 16l4 4L17 7l-3 3"></path></svg>';

  const p = document.createElement("p");
  p.className = "app-empty-text";
  p.textContent = text || "No UPI links or QR codes detected here yet.";

  wrap.appendChild(icon);
  wrap.appendChild(p);
  return wrap;
}

/* ---- Visual helpers (toasts, stat pop, skeletons) ---- */

function showToast(message, kind) {
  if (typeof window.toast === "function") window.toast(message, kind);
}

/** Re-render a stat and give its card a little pop so changes are noticeable. */
function setCount(id, value) {
  const el = $(id);
  if (!el) return;
  const next = String(value);
  if (el.textContent === next) return;
  el.textContent = next;
  const card = el.closest ? el.closest(".app-stat-card") : null;
  if (card) {
    card.classList.remove("bump");
    void card.offsetWidth; // restart the animation
    card.classList.add("bump");
  }
}

/** Shimmer rows shown while data is on its way. */
function skeletonRows(count, cls) {
  const frag = document.createDocumentFragment();
  for (let i = 0; i < count; i++) {
    const row = document.createElement("div");
    row.className = "app-skeleton " + (cls || "app-skeleton-row");
    frag.appendChild(row);
  }
  return frag;
}

/* ---- Finding helpers ---- */

function payeeVpa(finding) {
  if (!finding) return "";
  const fromFields = finding.parsed_upi && finding.parsed_upi.fields && finding.parsed_upi.fields.pa;
  if (fromFields) return fromFields;
  const match = String(finding.upi_uri || "").match(/pa=([^&]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

function tierOf(finding) {
  return (finding && finding.tier) || "OFFLINE_LOCAL_CHECK";
}

function tierMeta(finding) {
  switch (tierOf(finding)) {
    case "HIGH_BLOCK_ESCROW": return { label: "Blocked", cls: "blocked" };
    case "MEDIUM_PAUSE_30S": return { label: "Caution", cls: "caution" };
    case "LOW_SAFE_HANDOFF": return { label: "Clear", cls: "clear" };
    default: return { label: "Local", cls: "local" };
  }
}

function tierCounts(findings) {
  const counts = { scanned: findings.length, blocked: 0, caution: 0, clear: 0 };
  findings.forEach((f) => {
    const t = tierOf(f);
    if (t === "HIGH_BLOCK_ESCROW") counts.blocked += 1;
    else if (t === "MEDIUM_PAUSE_30S") counts.caution += 1;
    else if (t === "LOW_SAFE_HANDOFF") counts.clear += 1;
  });
  return counts;
}

function renderCounts(counts) {
  setCount("scannedCount", counts.scanned);
  setCount("blockedCount", counts.blocked);
  setCount("cautionCount", counts.caution);
  setCount("noFlagsCount", counts.clear);

  // chip counters on the tab page
  setCount("countAll", counts.scanned);
  setCount("countBlocked", counts.blocked);
  setCount("countCaution", counts.caution);
  setCount("countClear", counts.clear);

  const itemCount = $("itemCount");
  if (itemCount) itemCount.textContent = counts.scanned + (counts.scanned === 1 ? " item" : " items");
}

/* ==============================================================
   Shared data access
   ============================================================== */

async function healthCheck() {
  const startedAt = Date.now();
  const res = await send({ type: "HEALTH_CHECK" });
  const ok = !!(res && res.ok);
  const latency = Date.now() - startedAt;
  setPill(ok);
  paintHealth(ok, latency, res);
  return ok;
}

/** Paint the home health bar and the settings connection chip. */
function paintHealth(ok, latency, res) {
  const bar = $("healthBar");
  if (bar) bar.classList.toggle("is-offline", !ok);

  setText("healthBackend", ok ? "Backend connected" : "Backend unreachable");
  setText("healthLatency", ok ? latency + " ms round-trip" : "no response");

  const data = (res && res.data) || {};
  const status = String(data.status || (ok ? "healthy" : "unknown"));
  setText("healthModel", ok ? "ML model · " + status : "local pre-check only");

  const conn = $("connState");
  if (conn) {
    const dot = conn.querySelector(".app-live-dot");
    conn.className = "app-conn-state " + (ok ? "ok" : "bad");
    conn.textContent = "";
    if (dot) conn.appendChild(dot);
    conn.appendChild(document.createTextNode(ok ? " connected" : " unreachable"));
  }
}

async function activeTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return (tabs && tabs[0]) || null;
  } catch (e) {
    return null;
  }
}

/** The tab the scan pages should talk to: the real browsing tab when the
 *  caller sits on one, otherwise the tab background.js last scanned
 *  (full-screen mode's own tab has no content script). */
async function targetTabId() {
  const tab = await activeTab();
  if (tab && typeof tab.id === "number" && !isExtensionUrl(tab.url)) return tab.id;
  const res = await send({ type: "GET_SCAN_CONTEXT" });
  return res && typeof res.tabId === "number" ? res.tabId : null;
}

function isExtensionUrl(url) {
  return typeof url === "string" && url.indexOf("chrome-extension://") === 0;
}

async function getTabFindings() {
  const tabId = await targetTabId();
  if (tabId === null) return [];
  const res = await send({ type: "GET_TAB_FINDINGS", tabId });
  return res && Array.isArray(res.findings) ? res.findings : [];
}

async function getDemoOverrides() {
  try {
    const stored = await chrome.storage.local.get("demoOverrides");
    return stored && stored.demoOverrides ? stored.demoOverrides : null;
  } catch (e) {
    return null;
  }
}

/* ==============================================================
   Page: HOME (popup.html) — status, live stats, recent activity
   ============================================================== */

const RECENT_LIMIT = 6;

async function initHome() {
  const findings = await getTabFindings();
  renderCounts(tierCounts(findings));
  await renderRecent();
}

/** Recent activity comes from the bounded scanHistory background.js keeps. */
async function renderRecent() {
  const host = $("recentList");
  if (!host) return;

  let history = [];
  try {
    const stored = await chrome.storage.local.get("scanHistory");
    history = (stored && stored.scanHistory) || [];
  } catch (e) { history = []; }

  const sync = $("healthSync");
  if (sync) {
    sync.textContent = history.length
      ? "last scan " + window.appRelTime(history[0].at)
      : "never scanned";
  }

  if (!history.length) return; // keep the markup's own empty state

  host.textContent = "";
  history.slice(0, RECENT_LIMIT).forEach((entry) => {
    const meta = tierMeta(entry);
    const row = document.createElement("a");
    row.className = "app-recent-item " + meta.cls;
    row.href = entry.uri
      ? "check.html?uri=" + encodeURIComponent(entry.uri)
      : "check.html";

    const vpa = document.createElement("span");
    vpa.className = "app-recent-vpa";
    vpa.textContent = entry.vpa || "unknown payee";

    const tier = document.createElement("span");
    tier.className = "app-item-tier " + meta.cls;
    tier.textContent = meta.label;

    const when = document.createElement("span");
    when.className = "app-recent-time";
    when.textContent = window.appRelTime(entry.at);

    row.appendChild(vpa);
    row.appendChild(tier);
    row.appendChild(when);
    host.appendChild(row);
  });
}

/* ==============================================================
   Page: TAB (tab.html) — scan summary, detected items, re-scan
   ============================================================== */

let activeFilter = "all";

function tabDemoFindings() {
  const now = Date.now();
  return [
    {
      transaction_id: "demo-blocked-1",
      upi_uri: "upi://pay?pa=claimprize99@ybl&pn=Prize+Claim",
      tier: "HIGH_BLOCK_ESCROW",
      risk_level: "CRITICAL",
      risk_score: 0.912,
      intent_source: "demo",
      analyzed_at: new Date(now - 41000).toISOString(),
      parsed_upi: { fields: { pa: "claimprize99@ybl", pn: "Prize Claim" } }
    },
    {
      transaction_id: "demo-caution-1",
      upi_uri: "upi://pay?pa=kindshop@okicici&pn=Kind+Shop",
      tier: "MEDIUM_PAUSE_30S",
      risk_level: "HIGH",
      risk_score: 0.548,
      intent_source: "demo",
      analyzed_at: new Date(now - 300000).toISOString(),
      parsed_upi: { fields: { pa: "kindshop@okicici", pn: "Kind Shop" } }
    },
    {
      transaction_id: "demo-clear-1",
      upi_uri: "upi://pay?pa=chai.corner@okicici&pn=Chai+Corner",
      tier: "LOW_SAFE_HANDOFF",
      risk_level: "LOW",
      risk_score: 0.114,
      intent_source: "demo",
      analyzed_at: new Date(now - 172800000).toISOString(),
      parsed_upi: { fields: { pa: "chai.corner@okicici", pn: "Chai Corner" } }
    }
  ];
}

async function initTabPage() {
  await refreshTabPanel();
  await paintTabMeta();

  const rescanBtn = $("rescanBtn");
  if (rescanBtn) rescanBtn.addEventListener("click", () => rescanPage(true));

  const list = $("detectedItems");
  if (list) list.addEventListener("click", onItemListClick);

  const chips = $("filterChips");
  if (chips) {
    chips.addEventListener("click", (e) => {
      const chip = e.target.closest(".app-chip[data-filter]");
      if (!chip) return;
      activeFilter = chip.dataset.filter;
      chips.querySelectorAll(".app-chip").forEach((c) => c.classList.toggle("active", c === chip));
      renderItemList(window.__lastFindings || []);
    });
  }

  // "Scan This Tab" brought the user here — run one scan straight away.
  rescanPage(false);
}

/** Which page are we looking at? (host + title, or an explanation in full-screen mode) */
async function paintTabMeta() {
  const el = $("tabMeta");
  if (!el) return;
  const tab = await activeTab();
  if (!tab || !tab.url) {
    el.textContent = "No active tab available.";
    return;
  }
  if (isExtensionUrl(tab.url)) {
    el.textContent = "Full-screen mode — showing the last page ScamScanner scanned.";
    return;
  }
  let host = tab.url;
  try { host = new URL(tab.url).hostname || tab.url; } catch (e) { /* keep raw */ }
  const title = tab.title ? String(tab.title).trim().slice(0, 70) : "";
  el.textContent = title ? host + " · " + title : host;
}

async function refreshTabPanel() {
  const liveFindings = await getTabFindings();
  const findings = liveFindings.length ? liveFindings : tabDemoFindings();
  window.__lastFindings = findings;
  window.__tabDemoMode = !liveFindings.length;
  const demoNote = $("tabDemoNote");
  if (demoNote) demoNote.style.display = window.__tabDemoMode ? "inline-flex" : "none";
  renderCounts(tierCounts(findings));
  renderItemList(findings);
  window.appLiveUpdated($("tabUpdated"), Date.now());
}

async function rescanPage(force) {
  const tabId = await targetTabId();
  const btn = $("rescanBtn");
  const status = $("scanStatus");

  if (tabId === null) {
    if (status) status.style.display = "none";
    showToast("No scannable tab found — open a normal web page first.", "warn");
    return;
  }

  if (force) await send({ type: "INVALIDATE_CACHE", tabId: tabId });

  if (status) status.style.display = "flex";
  appSetBusy(btn, true, "Scanning…");

  try {
    await chrome.tabs.sendMessage(tabId, { type: "RESCAN_TAB" });
  } catch (e) {
    // No content script on this page (chrome://, Web Store, …) — nothing to scan.
    if (status) status.style.display = "none";
    appSetBusy(btn, false);
    showToast("This page can't be scanned (browser page).", "warn");
    return;
  }

  const list = $("detectedItems");
  if (list && !list.querySelector(".app-item") && !list.querySelector(".app-skeleton")) {
    list.textContent = "";
    list.appendChild(skeletonRows(2));
  }

  [800, 1800, 3200].forEach((ms, i, arr) => {
    setTimeout(async () => {
      await refreshTabPanel();
      if (i === arr.length - 1) {
        if (status) status.style.display = "none";
        appSetBusy(btn, false);
        const n = (window.__lastFindings || []).length;
        if (force) {
          showToast(n ? "Scan complete — " + n + " finding(s)." : "Scan complete — nothing flagged.", n ? "info" : "success");
        }
      }
    }, ms);
  });
}

function renderItemList(findings) {
  const list = $("detectedItems");
  if (!list) return;
  list.textContent = "";

  const visible = findings.filter((f) => {
    if (activeFilter === "all") return true;
    const t = tierOf(f);
    if (activeFilter === "blocked") return t === "HIGH_BLOCK_ESCROW";
    if (activeFilter === "caution") return t === "MEDIUM_PAUSE_30S";
    if (activeFilter === "clear") return t === "LOW_SAFE_HANDOFF";
    return true;
  });

  if (!visible.length) {
    const empty = emptyStateNode(
      findings.length
        ? "Nothing matches this filter — try “All”."
        : "No UPI links or QR codes detected here yet."
    );
    list.appendChild(empty);
    return;
  }

  visible.forEach((finding) => {
    const meta = tierMeta(finding);

    const row = document.createElement("div");
    row.className = "app-item";
    row.dataset.tier = meta.cls;

    const info = document.createElement("div");
    info.className = "app-item-info";
    const vpa = document.createElement("div");
    vpa.className = "app-item-vpa";
    vpa.textContent = payeeVpa(finding) || "Unknown payee";
    vpa.title = finding.upi_uri || "";

    const source = document.createElement("div");
    source.className = "app-item-source";
    const when = finding.analyzed_at ? window.appRelTime(finding.analyzed_at) : "just now";
    source.textContent = [
      finding.risk_level || "",
      typeof finding.risk_score === "number" ? "score " + finding.risk_score.toFixed(2) : "",
      finding.intent_source && finding.intent_source !== "chrome_dom" ? finding.intent_source : "",
      when
    ].filter(Boolean).join(" · ");
    source.title = source.textContent;

    info.appendChild(vpa);
    info.appendChild(source);

    const pill = document.createElement("span");
    pill.className = "app-item-tier " + meta.cls;
    pill.textContent = meta.label;

    const actions = document.createElement("div");
    actions.className = "app-item-actions";

    const viewBtn = document.createElement("button");
    viewBtn.type = "button";
    viewBtn.className = "app-btn-small app-btn-view";
    viewBtn.dataset.action = "view";
    viewBtn.dataset.uri = finding.upi_uri || "";
    viewBtn.title = "Open in Quick Check";
    viewBtn.textContent = "View";

    const reportBtn = document.createElement("button");
    reportBtn.type = "button";
    reportBtn.className = "app-btn-small app-btn-report";
    reportBtn.dataset.action = "report";
    reportBtn.dataset.vpa = payeeVpa(finding);
    reportBtn.title = "Report this payee";
    reportBtn.textContent = "Report";

    actions.appendChild(viewBtn);
    actions.appendChild(reportBtn);

    row.appendChild(info);
    row.appendChild(pill);
    row.appendChild(actions);
    list.appendChild(row);
  });
}

function onItemListClick(event) {
  const btn = event.target.closest("button[data-action]");
  if (!btn) return;

  if (btn.dataset.action === "view") {
    const uri = btn.dataset.uri || "";
    window.location.href = uri
      ? "check.html?uri=" + encodeURIComponent(uri)
      : "check.html";
  } else {
    const vpa = btn.dataset.vpa || "";
    window.location.href = vpa
      ? "feed.html?vpa=" + encodeURIComponent(vpa)
      : "feed.html";
  }
}

/* ==============================================================
   Page: CHECK (check.html) — Quick Check / forensic breakdown
   ============================================================== */

let currentFinding = null;

async function initCheckPage() {
  const input = $("uriInput");
  const analyzeBtn = $("checkBtn");
  if (analyzeBtn) analyzeBtn.addEventListener("click", runQuickCheck);
  if (input) {
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runQuickCheck();
      }
    });
    input.addEventListener("input", () => {
      const clear = $("clearInput");
      if (clear) clear.hidden = !input.value;
    });
  }

  const clearBtn = $("clearInput");
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (input) {
        input.value = "";
        input.focus();
        clearBtn.hidden = true;
      }
      const card = $("forensicBreakdown");
      if (card) card.style.display = "none";
      const banner = $("decisionBanner");
      if (banner) banner.style.display = "none";
      const actions = $("actionRow");
      if (actions) actions.style.display = "none";
      setMsg("checkMsg", "", "");
    });
  }

  // Example chips — one tap runs a real analysis on a sample value.
  const chips = $("exampleChips");
  if (chips && input) {
    chips.addEventListener("click", (e) => {
      const chip = e.target.closest(".app-chip[data-uri]");
      if (!chip) return;
      input.value = chip.dataset.uri;
      const clear = $("clearInput");
      if (clear) clear.hidden = false;
      runQuickCheck();
    });
  }

  const reportBtn = $("reportBtn");
  if (reportBtn) {
    reportBtn.addEventListener("click", () => {
      const vpa = payeeVpa(currentFinding);
      window.location.href = vpa
        ? "feed.html?vpa=" + encodeURIComponent(vpa)
        : "feed.html";
    });
  }

  const dossierBtn = $("dossierBtn");
  if (dossierBtn) dossierBtn.addEventListener("click", openDossier);

  const copyBtn = $("copyBtn");
  if (copyBtn) copyBtn.addEventListener("click", copyFindingDetails);

  // Arrived from a "View" action on the tab page → analyze straight away.
  const prefill = new URLSearchParams(window.location.search).get("uri");
  if (prefill && input) {
    input.value = prefill;
    const clear = $("clearInput");
    if (clear) clear.hidden = false;
    runQuickCheck();
  } else {
    setMsg("checkMsg", "Paste a payment link or VPA — or tap an example above.", "info");
  }
}

/** Copy the full forensic breakdown (and the raw URI) to the clipboard. */
async function copyFindingDetails() {
  const f = currentFinding;
  if (!f) {
    showToast("Run an analysis first.", "warn");
    return;
  }
  const fields = (f.parsed_upi && f.parsed_upi.fields) || {};
  const lines = [
    "ScamScanner forensic breakdown",
    "VPA: " + (fields.pa || "—"),
    "Display name: " + (fields.pn || "—") + (f.parsed_upi && f.parsed_upi.pn_trusted === false ? " (untrusted, stripped)" : ""),
    "Risk score: " + (typeof f.risk_score === "number" ? f.risk_score.toFixed(3) : "—"),
    "Risk level: " + (f.risk_level || "—"),
    "Decision: " + (f.firewall_decision || "—"),
    "Tier: " + tierOf(f),
    "Rules: " + ((f.triggered_rules || []).join(", ") || "none"),
    "Transaction: " + (f.transaction_id || "—"),
    "URI: " + (f.upi_uri || "")
  ];

  const text = lines.join("\n");
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    showToast("Details copied to clipboard.", "success");
  } catch (e) {
    showToast("Could not copy — select the values manually.", "error");
  }
}

async function runQuickCheck() {
  const input = $("uriInput");
  const uri = input ? input.value.trim() : "";
  if (!uri) {
    setMsg("checkMsg", "Enter a upi:// URI or a payee VPA.", "error");
    showToast("Nothing to analyze yet.", "warn");
    if (input) input.focus();
    return;
  }

  const card = $("forensicBreakdown");
  if (card) card.style.display = "none";
  hideBanner();
  setMsg("checkMsg", "Running firewall, fraud model and reputation lookups…", "info");
  appSetBusy($("checkBtn"), true, "Analyzing…");

  const startedAt = Date.now();
  const demoOverrides = await getDemoOverrides();
  const res = await send({
    type: "ANALYZE_UPI",
    upi_uri: uri,
    intent_source: "chrome_dom",
    demoOverrides: demoOverrides || undefined
  });
  appSetBusy($("checkBtn"), false);

  if (res && res.ok === false) {
    const message = (res.error && res.error.message) || "Backend unreachable.";
    setMsg("checkMsg", message, "error");
    setPill(false);
    paintHealth(false, Date.now() - startedAt, res);
    showBanner("local", "Offline", "Backend unreachable — nothing was sent. Fix the URL in Settings.");
    showToast("Backend unreachable.", "error");
    return;
  }

  const finding = res && res.finding;
  if (!finding) {
    setMsg("checkMsg", "No analysis returned for that value.", "error");
    return;
  }

  currentFinding = finding;
  renderFinding(finding);
  const elapsed = Date.now() - startedAt;

  if (res.offline) {
    setPill(false);
    paintHealth(false, elapsed, res);
    setMsg("checkMsg", "Backend unreachable — this is the local pre-check only (no ML or reputation data).", "error");
    showToast("Local pre-check only — backend offline.", "warn");
  } else if (res.cached) {
    setPill(true);
    setMsg("checkMsg", "Cached result (" + elapsed + " ms).", "info");
  } else {
    setPill(true);
    setMsg("checkMsg", "Analyzed in " + elapsed + " ms.", "info");
    showToast(verdictToastText(finding), verdictToastKind(finding));
  }
}

function verdictToastKind(finding) {
  const t = tierOf(finding);
  return t === "HIGH_BLOCK_ESCROW" ? "error" : t === "MEDIUM_PAUSE_30S" ? "warn" : "success";
}

function verdictToastText(finding) {
  const score = typeof finding.risk_score === "number" ? finding.risk_score.toFixed(3) : "—";
  return "Risk " + score + " → " + tierMeta(finding).label;
}

/* ---- Verdict banner ---- */

function showBanner(kind, title, body) {
  const banner = $("decisionBanner");
  if (!banner) return;
  banner.textContent = "";
  banner.className = "app-banner " + kind;

  const head = document.createElement("strong");
  head.textContent = title;
  const text = document.createElement("span");
  text.textContent = body;

  banner.appendChild(head);
  banner.appendChild(text);
  banner.style.display = "flex";
}

function hideBanner() {
  const banner = $("decisionBanner");
  if (banner) banner.style.display = "none";
}

function paintBanner(finding) {
  const fields = (finding.parsed_upi && finding.parsed_upi.fields) || {};
  const t = tierOf(finding);
  const score = typeof finding.risk_score === "number" ? finding.risk_score.toFixed(3) : "—";
  const decision = finding.firewall_decision || "—";

  if (t === "HIGH_BLOCK_ESCROW") {
    showBanner("block", "Blocked",
      "4-hour escrow hold. Payee " + (fields.pa || "unknown") + " scored " + score +
      " (" + decision + "). Do not pay — report it.");
  } else if (t === "MEDIUM_PAUSE_30S") {
    showBanner("warn", "Pause 30s",
      "Score " + score + " (" + decision + "). Wait 30 seconds and re-read who you are paying.");
  } else if (t === "LOW_SAFE_HANDOFF") {
    showBanner("pass", "Clear",
      "Score " + score + " (" + decision + "). No known flags — still verify the payee in your app.");
  } else {
    showBanner("local", "Local check",
      "Backend was unreachable, so this is a local pre-check only (score " + score + ").");
  }
}

/* ---- Risk gauge ---- */

function paintGauge(finding) {
  const arc = $("gaugeArc");
  const scoreEl = $("gaugeScore");
  const labelEl = $("gaugeLabel");
  if (!arc || !scoreEl || !labelEl) return;

  const raw = typeof finding.risk_score === "number" ? finding.risk_score : null;
  const score = raw === null ? null : Math.max(0, Math.min(1, raw));
  const LEN = 176; // semicircle path length fallback
  const level = score === null ? "" : score >= 0.75 ? "risk-high" : score >= 0.4 ? "risk-medium" : "risk-low";

  arc.classList.remove("risk-medium", "risk-high");
  if (level) arc.classList.add(level);

  let total = LEN;
  try {
    if (typeof arc.getTotalLength === "function") total = arc.getTotalLength() || LEN;
  } catch (e) { total = LEN; }

  const target = score === null ? total : total * (1 - score);
  arc.style.strokeDasharray = total;
  arc.style.strokeDashoffset = total;
  const animate = () => { arc.style.strokeDashoffset = target; };
  if (typeof requestAnimationFrame === "function") requestAnimationFrame(animate);
  else animate();

  scoreEl.textContent = score === null ? "—" : score.toFixed(3);
  labelEl.textContent = score === null ? "risk score" :
    score >= 0.75 ? "high risk" : score >= 0.4 ? "medium risk" : "low risk";
}

function renderFinding(finding) {
  const parsed = finding.parsed_upi || {};
  const fields = parsed.fields || {};

  setText("valueVpa", fields.pa || "—");
  $("valueVpa") && $("valueVpa").classList.add("mono");

  // Display name: never trusted — strip it and say so.
  const striped = $("stripedPn");
  const pn = fields.pn;
  if (pn && parsed.pn_trusted === false) {
    setText("valuePn", "—");
    if (striped) {
      striped.textContent = 'Untrusted display name stripped: "' + pn + '"';
      striped.style.display = "block";
    }
  } else {
    setText("valuePn", pn || "—");
    if (striped) striped.style.display = "none";
  }

  const brand = finding.brand_analysis;
  if (brand && brand.matched_brand) {
    const score = typeof brand.similarity_score === "number" ? brand.similarity_score.toFixed(1) : "?";
    setText("valueBrand", brand.matched_brand + " (" + score + "% match)");
  } else {
    setText("valueBrand", "No known brand match");
  }

  const score = typeof finding.risk_score === "number" ? finding.risk_score : null;
  const riskEl = $("valueRisk");
  if (riskEl) {
    riskEl.textContent = score === null ? "—" : score.toFixed(3);
    riskEl.classList.remove("risk-low", "risk-medium", "risk-high");
    if (score !== null) {
      riskEl.classList.add(score >= 0.75 ? "risk-high" : score >= 0.4 ? "risk-medium" : "risk-low");
    }
  }

  setText("valueLevel", finding.risk_level || "—");
  setText("valueDecision", finding.firewall_decision || "—");

  const ml = finding.ml_prediction;
  if (ml && ml.status === "SCORED") {
    const prob = typeof ml.fraud_probability === "number" ? ml.fraud_probability.toFixed(3) : "—";
    const ms = ml.inference_ms !== undefined && ml.inference_ms !== null ? ml.inference_ms : "—";
    setText("valueMlStatus", "SCORED · " + ms + "ms · probability " + prob);
  } else if (ml && ml.status === "SKIPPED_MISSING_FEATURES") {
    setText("valueMlStatus", "SKIPPED · missing " + (ml.missing_features || []).join(", "));
  } else {
    setText("valueMlStatus", (ml && ml.status) || "—");
  }

  const explanations = finding.explanations || [];
  setText(
    "valueExplanations",
    explanations.length ? explanations.join(" · ") : "No specific explanations"
  );

  // Triggered rules as pills
  const riskLine = $("riskLine");
  if (riskLine) {
    riskLine.textContent = "";
    const rules = finding.triggered_rules || [];
    if (rules.length) {
      const cls =
        finding.firewall_decision === "BLOCK" ? "blocked" :
        finding.firewall_decision === "WARN" ? "caution" : "allow";
      rules.forEach((rule) => {
        const pill = document.createElement("span");
        pill.className = "app-risk-pill " + cls;
        pill.textContent = rule;
        riskLine.appendChild(pill);
      });
      riskLine.style.display = "flex";
    } else {
      riskLine.style.display = "none";
    }
  }

  const card = $("forensicBreakdown");
  if (card) card.style.display = "block";
  const actions = $("actionRow");
  if (actions) actions.style.display = "flex";

  paintBanner(finding);
  paintGauge(finding);
  paintMeta(finding);

  if (finding.explanation_status === "PENDING" && finding.transaction_id) {
    loadShap(finding.transaction_id);
  } else {
    const box = $("shapWaterfall");
    if (box) {
      box.textContent = "";
      box.style.display = "none";
    }
  }
}

/** Transaction id / latency / analysis time under the detail rows. */
function paintMeta(finding) {
  const meta = $("findingMeta");
  if (!meta) return;
  meta.textContent = "";

  const bits = [];
  if (finding.transaction_id) bits.push("tx " + finding.transaction_id);
  if (typeof finding.latency_ms === "number") bits.push(finding.latency_ms + " ms");
  if (finding.analyzed_at) bits.push(window.appRelTime(finding.analyzed_at));
  if (finding.intent_source) bits.push("src " + finding.intent_source);
  if (finding.offline) bits.push("offline");

  if (!bits.length) {
    meta.style.display = "none";
    return;
  }
  bits.forEach((b) => {
    const span = document.createElement("span");
    span.textContent = b;
    meta.appendChild(span);
  });
  meta.style.display = "flex";
}

async function loadShap(txId) {
  const box = $("shapWaterfall");
  if (!box) return;
  box.style.display = "block";
  box.textContent = "";

  const title = document.createElement("div");
  title.className = "app-ml-title";
  title.textContent = "Why this score · SHAP";
  box.appendChild(title);
  box.appendChild(skeletonRows(3, "app-skeleton-line"));

  // background.js retries with backoff (retryCount 0 → up to 3).
  const res = await send({ type: "FETCH_SHAP", tx_id: txId, retryCount: 0 });
  box.textContent = "";

  const features = res && res.ok && res.data && res.data.top_features;
  if (!features || !features.length) {
    const head = document.createElement("div");
    head.className = "app-ml-title";
    head.textContent = "Why this score · SHAP";
    box.appendChild(head);
    const p = document.createElement("p");
    p.className = "app-ml-status";
    p.textContent = "The explanation is still cooking — reopen this result in a few seconds.";
    box.appendChild(p);
    return;
  }
  renderShap(box, res.data);
}

function renderShap(box, data) {
  const head = document.createElement("div");
  head.className = "app-ml-waterfall-head";
  const base = document.createElement("span");
  base.className = "app-ml-label";
  base.textContent = "Base " + Number(data.base_value || 0).toFixed(3);
  const pred = document.createElement("span");
  pred.className = "app-ml-label";
  pred.textContent = "Prediction " + Number(data.prediction_score || 0).toFixed(3);
  head.appendChild(base);
  head.appendChild(pred);
  box.appendChild(head);

  (data.top_features || []).forEach((feat) => {
    const row = document.createElement("div");
    row.className = "app-ml-feature";

    const label = document.createElement("span");
    label.className = "app-ml-label";
    label.textContent = (feat.label || feat.feature || "feature") + ": " + feat.value;

    const value = document.createElement("span");
    value.className = "app-ml-value";
    value.textContent = Number(feat.shap_value || 0).toFixed(3);

    const track = document.createElement("span");
    track.className = "app-ml-track";
    const bar = document.createElement("span");
    const isUp = String(feat.direction).replace("-", "_") === "risk_up";
    bar.className = "app-ml-bar " + (isUp ? "up" : "down");
    bar.style.width = Math.min(Math.abs(Number(feat.shap_value || 0)) * 100, 100) + "%";
    track.appendChild(bar);

    row.appendChild(label);
    row.appendChild(value);
    row.appendChild(track);
    box.appendChild(row);
  });
}

async function openDossier() {
  let portalBase = "http://localhost:3000";
  try {
    const stored = await chrome.storage.local.get("portalBaseUrl");
    if (stored && stored.portalBaseUrl) portalBase = stored.portalBaseUrl;
  } catch (e) { /* keep default */ }
  portalBase = String(portalBase).replace(/\/+$/, "");

  const f = currentFinding;
  const fields = (f && f.parsed_upi && f.parsed_upi.fields) || {};
  const params = new URLSearchParams();
  params.set("vpa", payeeVpa(f) || "unknown");
  params.set("amount", fields.am !== undefined && fields.am !== null ? String(fields.am) : "—");
  params.set("tx_id", (f && f.transaction_id) || "—");

  const url = portalBase + "/report-1930?" + params.toString();
  try {
    await chrome.tabs.create({ url });
  } catch (e) {
    window.open(url, "_blank");
  }
}

/* ==============================================================
   Page: FEED (feed.html) — threat feed + manual report
   ============================================================== */

const RISKY_CATEGORIES = [
  "PHISHING", "QR_SCAM", "DIGITAL_ARREST", "FAKE_KYC", "FAKE_REFUND",
  "TASK_SCAM", "IMPERSONATION", "MANDATE_SCAM"
];

async function initFeedPage() {
  const refreshBtn = $("refreshFeed");
  if (refreshBtn) refreshBtn.addEventListener("click", () => loadFeed(true));

  const form = $("reportForm");
  if (form) form.addEventListener("submit", submitReport);

  const vpa = new URLSearchParams(window.location.search).get("vpa");
  if (vpa) {
    const box = $("reportVpa");
    if (box && !box.value) box.value = vpa;
    if (vpa) showToast("Report form pre-filled with " + vpa, "info");
  }

  // live character counter on the description
  const desc = $("reportDescription");
  const counter = $("descCount");
  if (desc && counter) {
    const update = () => {
      counter.textContent = String(desc.value.trim().length);
      counter.parentElement.classList.toggle("ok", desc.value.trim().length >= 10);
    };
    desc.addEventListener("input", update);
    update();
  }

  loadFeed(false);
}

async function loadFeed(showBusy) {
  const list = $("feedList");
  if (!list) return;

  const btn = $("refreshFeed");
  if (showBusy) {
    appSetBusy(btn, true, "Loading…");
    list.textContent = "";
    list.appendChild(skeletonRows(3));
  }

  const res = await send({ type: "FETCH_THREAT_FEED" });
  appSetBusy(btn, false);
  list.textContent = "";

  if (!res || !res.ok) {
    setPill(false);
    const empty = document.createElement("div");
    empty.className = "app-empty-state";
    const p = document.createElement("p");
    p.className = "app-empty-text";
    p.textContent = "Could not load the threat feed — is the backend running?";
    empty.appendChild(p);
    list.appendChild(empty);
    setText("feedCount", "— reports");
    return;
  }

  const items = (res.data && res.data.items) || [];
  setText("feedCount", items.length + (items.length === 1 ? " report" : " reports"));
  window.appLiveUpdated($("feedUpdated"), Date.now());
  if (showBusy) showToast("Feed refreshed.", "success");

  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "app-empty-state";
    const p = document.createElement("p");
    p.className = "app-empty-text";
    p.textContent = "No community reports yet — be the first to file one below.";
    empty.appendChild(p);
    list.appendChild(empty);
    return;
  }

  items.forEach((item) => {
    const row = document.createElement("div");
    const category = String(item.scam_category || "OTHER");
    const risky = RISKY_CATEGORIES.indexOf(category) !== -1;
    row.className = "app-feed-item" + (risky ? " risky" : "");

    const main = document.createElement("div");
    main.className = "app-feed-main";

    const top = document.createElement("div");
    top.className = "app-feed-meta";

    const cat = document.createElement("span");
    cat.className = "category " + (risky ? "blocked" : "");
    cat.textContent = category;

    const vpaEl = document.createElement("span");
    vpaEl.className = "vpa";
    vpaEl.textContent = item.vpa || "—";
    vpaEl.title = item.vpa || "";

    top.appendChild(cat);
    top.appendChild(vpaEl);

    const when = document.createElement("span");
    when.className = "timestamp";
    when.textContent = item.timestamp ? window.appRelTime(item.timestamp) : "—";

    main.appendChild(top);
    main.appendChild(when);

    row.appendChild(main);
    list.appendChild(row);
  });
}

async function submitReport(event) {
  event.preventDefault();

  const category = $("reportCategory") ? $("reportCategory").value : "";
  const description = $("reportDescription") ? $("reportDescription").value.trim() : "";
  const vpa = $("reportVpa") ? $("reportVpa").value.trim() : "";
  const submitBtn = $("reportSubmit");

  const reject = (msg, field) => {
    setMsg("formMsg", msg, "error");
    if (field) {
      field.classList.remove("invalid");
      void field.offsetWidth;
      field.classList.add("invalid");
      field.focus();
    }
    showToast(msg, "error");
  };

  if (!category) return reject("Pick a scam category.", $("reportCategory"));
  if (!vpa) return reject("Payee VPA is required — copy it from the payment screen.", $("reportVpa"));
  if (description.length < 10) return reject("Description must be at least 10 characters.", $("reportDescription"));

  const disallowed = ["<script", "javascript:", "onerror=", "onload="];
  if (disallowed.some((p) => description.toLowerCase().indexOf(p) !== -1)) {
    return reject("Description contains disallowed content.", $("reportDescription"));
  }

  setMsg("formMsg", "Submitting…", "info");
  appSetBusy(submitBtn, true, "Submitting…");

  const res = await send({
    type: "SUBMIT_REPORT",
    vpa: vpa,
    scam_category: category,
    description: description,
    transaction_ref: null,
    evidence_metadata: {
      source: "chrome_extension",
      page_origin: window.location.origin,
      intent_type: "UNKNOWN"
    }
  });

  appSetBusy(submitBtn, false);

  if (res && res.ok) {
    setMsg("formMsg", "Report submitted — thank you.", "success");
    if ($("reportDescription")) $("reportDescription").value = "";
    if ($("descCount")) setText("descCount", "0");
    showToast("Report filed — thank you.", "success");
    loadFeed(false);
  } else if (res && res.status === 409) {
    reject("Already reported by this browser.");
  } else if (res && res.status === 422) {
    reject("Invalid VPA or category.");
  } else if (res && res.status === 429) {
    reject("Rate limited — try again in a minute.");
  } else {
    reject("Report failed: " + ((res && res.error && res.error.message) || "unknown error"));
  }
}

/* ==============================================================
   Page: SETTINGS (settings.html) — connection + demo simulator
   ============================================================== */

function readDemoUI() {
  return {
    enabled: !!($("demoMasterToggle") && $("demoMasterToggle").checked),
    amount: $("demoAmount") ? $("demoAmount").value : "",
    is_new_vpa: !!($("demoIsNewVpa") && $("demoIsNewVpa").checked),
    sim_changed_24h: !!($("demoSimChanged") && $("demoSimChanged").checked),
    is_new_device: !!($("demoNewDevice") && $("demoNewDevice").checked),
    is_odd_hour: !!($("demoOddHour") && $("demoOddHour").checked)
  };
}

function paintDemoUI(demo) {
  const master = $("demoMasterToggle");
  if (master) master.checked = !!demo.enabled;
  if ($("demoIsNewVpa")) $("demoIsNewVpa").checked = !!demo.is_new_vpa;
  if ($("demoSimChanged")) $("demoSimChanged").checked = !!demo.sim_changed_24h;
  if ($("demoNewDevice")) $("demoNewDevice").checked = !!demo.is_new_device;
  if ($("demoOddHour")) $("demoOddHour").checked = !!demo.is_odd_hour;
  if ($("demoAmount")) $("demoAmount").value = demo.amount || "";
  const drawer = $("demoDrawer");
  if (drawer) drawer.style.display = demo.enabled ? "block" : "none";
}

async function persistDemo() {
  const demo = readDemoUI();
  const drawer = $("demoDrawer");
  if (drawer) drawer.style.display = demo.enabled ? "block" : "none";
  try {
    await chrome.storage.local.set({ demoOverrides: demo });
  } catch (e) { /* storage unavailable */ }
}

async function initSettingsPage() {
  let stored = {};
  try {
    stored = await chrome.storage.local.get([
      "apiBaseUrl", "portalBaseUrl", "apiKey", "demoOverrides"
    ]);
  } catch (e) { /* fall back to defaults */ }

  if ($("settingApiBase")) $("settingApiBase").value = stored.apiBaseUrl || "http://127.0.0.1:8000";
  if ($("settingPortalBase")) $("settingPortalBase").value = stored.portalBaseUrl || "http://localhost:3000";
  if ($("settingApiKey")) $("settingApiKey").value = stored.apiKey || "";

  paintDemoUI(
    Object.assign(
      {
        enabled: false, amount: "",
        is_new_vpa: false, sim_changed_24h: false, is_new_device: false, is_odd_hour: false
      },
      stored.demoOverrides || {}
    )
  );

  const testBtn = $("testConn");
  if (testBtn) testBtn.addEventListener("click", saveAndTestConnection);

  const resetBtn = $("resetDefaults");
  if (resetBtn) resetBtn.addEventListener("click", resetToDefaults);

  const master = $("demoMasterToggle");
  if (master) {
    master.addEventListener("change", () => {
      persistDemo();
      showToast(master.checked ? "Demo overrides ON — every check is forced." : "Demo overrides off.", master.checked ? "warn" : "success");
    });
  }

  ["demoIsNewVpa", "demoSimChanged", "demoNewDevice", "demoOddHour", "demoAmount"].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("change", persistDemo);
  });
}

async function resetToDefaults() {
  if ($("settingApiBase")) $("settingApiBase").value = "http://127.0.0.1:8000";
  if ($("settingPortalBase")) $("settingPortalBase").value = "http://localhost:3000";
  if ($("settingApiKey")) $("settingApiKey").value = "";
  paintDemoUI({
    enabled: false, amount: "",
    is_new_vpa: false, sim_changed_24h: false, is_new_device: false, is_odd_hour: false
  });

  try {
    await chrome.storage.local.set({
      apiBaseUrl: "http://127.0.0.1:8000",
      portalBaseUrl: "http://localhost:3000",
      apiKey: "",
      demoOverrides: readDemoUI()
    });
  } catch (e) { /* storage unavailable */ }

  setMsg("settingsMsg", "Defaults restored.", "info");
  showToast("Settings reset to defaults.", "success");
}

async function saveAndTestConnection(event) {
  if (event) event.preventDefault();

  const apiBase = ($("settingApiBase") ? $("settingApiBase").value : "").trim().replace(/\/+$/, "");
  const portalBase = ($("settingPortalBase") ? $("settingPortalBase").value : "").trim().replace(/\/+$/, "");
  const apiKey = ($("settingApiKey") ? $("settingApiKey").value : "").trim();

  try {
    await chrome.storage.local.set({
      apiBaseUrl: apiBase || "http://127.0.0.1:8000",
      portalBaseUrl: portalBase || "http://localhost:3000",
      apiKey: apiKey
    });
  } catch (e) { /* storage unavailable */ }

  const btn = $("testConn");
  appSetBusy(btn, true, "Testing…");
  const startedAt = Date.now();
  const res = await send({ type: "HEALTH_CHECK" });
  appSetBusy(btn, false);

  const elapsed = Date.now() - startedAt;
  const ok = !!(res && res.ok);
  setPill(ok);
  paintHealth(ok, elapsed, res);

  const meta = $("connMeta");
  if (meta) {
    meta.textContent = "";
    const bits = ["api " + (apiBase || "http://127.0.0.1:8000"), ok ? elapsed + " ms" : "no response"];
    bits.forEach((b) => {
      const span = document.createElement("span");
      span.textContent = b;
      meta.appendChild(span);
    });
    meta.style.display = "flex";
  }

  if (ok) {
    setMsg("settingsMsg", "Connected — settings saved.", "success");
    showToast("Connected to the backend (" + elapsed + " ms).", "success");
  } else {
    const reason = (res && res.error && res.error.message) || "no response";
    setMsg("settingsMsg", "Saved, but the backend is unreachable (" + reason + ").", "error");
    showToast("Backend unreachable — settings saved locally.", "error");
  }
}

/* ==============================================================
   Boot
   ============================================================== */

document.addEventListener("DOMContentLoaded", () => {
  healthCheck();

  switch (PAGE) {
    case "home": initHome(); break;
    case "tab": initTabPage(); break;
    case "check": initCheckPage(); break;
    case "feed": initFeedPage(); break;
    case "settings": initSettingsPage(); break;
    default: break; // help — navigation only
  }
});

// Live updates when background.js finishes a scan on the active tab.
if (chrome && chrome.runtime && chrome.runtime.onMessage && typeof chrome.runtime.onMessage.addListener === "function") chrome.runtime.onMessage.addListener((message) => {
  if (!message || message.type !== "ANALYZE_RESULT") return;
  const finding = message.finding;
  if (!finding || !finding.tier) return;

  if (PAGE === "home") {
    getTabFindings().then((f) => renderCounts(tierCounts(f)));
    renderRecent();
    showToast(verdictToastText(finding), verdictToastKind(finding));
  } else if (PAGE === "tab") {
    refreshTabPanel();
    showToast(verdictToastText(finding), verdictToastKind(finding));
  } else if (PAGE === "check" && !currentFinding) {
    // A scan finished while Quick Check is idle → offer it as a starting point.
    showToast("New scan: " + verdictToastText(finding), "info");
  }
});
