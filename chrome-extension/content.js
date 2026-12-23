// content.js — Live DOM & QR Firewall
// Scripts-loaded on every webpage. Detects UPI links, QR codes, plain-text URIs.
// Communicates with background.js via chrome.runtime.sendMessage.
// ALL DOM modifications use document.createElement + textContent (ZERO innerHTML with API data).

// === 1. Initialisation ===
function onLoad() {
  // wait for body if called early
  if (!document.body) {
    setTimeout(onLoad, 50); return;
  }
  startScanning();
}
document.addEventListener("DOMContentLoaded", onLoad);
// also support late injection
setTimeout(onLoad, 500);

// === 2. Host → intent_source Classifier (from ScamScannerConfig) ===
function classifyIntentSource(host) {
  if (typeof globalThis.ScamScannerConfig !== "undefined" && globalThis.ScamScannerConfig.getIntentSource) {
    // if called from a page context, use the page's host
    // but content.js runs in the page context, so we determine from the page's hostname
    // We'll use the direct mapper; the spec mapping is in background.js shared config
    // For content.js, we do a simple lookup:
    const mapper = {
      "web.whatsapp.com": "whatsapp_web",
      "web.telegram.org": "telegram_web",
      "mail.google.com": "email_webmail",
      "outlook.live.com": "email_webmail",
      "outlook.office.com": "email_webmail",
      "mail.yahoo.com": "email_webmail",
      "mail.proton.me": "email_webmail"
    };
    return mapper[host] || "chrome_dom";
  }
  // fallback using the spec's exact mapping
  const hostBasedMapper = {
    "web.whatsapp.com": "whatsapp_web",
    "web.telegram.org": "telegram_web",
    "mail.google.com": "email_webmail",
    "outlook.live.com": "email_webmail",
    "outlook.office.com": "email_webmail",
    "mail.yahoo.com": "email_webmail",
    "mail.proton.me": "email_webmail",
    "mail.googlemail.com": "email_webmail"
  };
  return hostBasedMapper[host] || "chrome_dom";
}

// === 3. DOM Discovery + MutationObserver ===
const MIN_QR_DIMENSION = 80;
const MAX_IMAGES_PER_BATCH = 40;
const SCAN_SIGNATURE_CACHE = new Set();

function makeScanSig(src, href, width, height) {
  return `${src||""}||${href||""}||${width||""}||${height||""}`;
}
function shouldSkipNode(node) {
  if (node.dataset.scamscannerSig) return true;
  const sig = makeScanSig(
    node.getAttribute("src"),
    node.getAttribute("href"),
    node.clientWidth,
    node.clientHeight
  );
  if (SCAN_SIGNATURE_CACHE.has(sig)) return true;
  return false;
}
function stampSig(node, src, href, width, height) {
  const sig = makeScanSig(src, href, width, height);
  node.dataset.scamscannerSig = sig;
  SCAN_SIGNATURE_CACHE.add(sig);
  if (SCAN_SIGNATURE_CACHE.size > 500) {
    SCAN_SIGNATURE_CACHE.clear(); // keep bounded
  }
}

// Initial scan + MutationObserver
function startScanning() {
  // initial batch
  scanNodeBatch([]);

  const observer = new MutationObserver((mutations) => {
    clearTimeout(window._scanner_to);
    window._scanner_to = setTimeout(() => scanNodeBatch([]), 300);
  });
  observer.observe(document.body, {
    childList: true, subtree: true, attributes: true,
    attributeFilter: ["href", "src"]
  });
}

// Scan a batch of nodes (debounced)
function scanNodeBatch(nodes) {
  const candidates = [];

  function walk(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
    if (shouldSkipNode(node)) return;
    if (node.dataset.scamscannerUi === "true") return; // skip our own UI

    // QR Images (>= 80x80 natural dims, downscaled to max 600px)
    if (node.tagName === "IMG") {
      const nw = node.naturalWidth || node.clientWidth;
      const nh = node.naturalHeight || node.clientHeight;
      if (nw >= MIN_QR_DIMENSION && nh >= MIN_QR_DIMENSION) {
        const maxDim = 600;
        const drawW = nw > maxDim ? maxDim : nw;
        const drawH = nh > maxDim ? maxDim : nh;
        stampSig(node, node.src, null, nw, nh);
        candidates.push({ element: node, drawW, drawH, src: node.src });
        if (candidates.length >= MAX_IMAGES_PER_BATCH) {
          processCandidates(candidates);
          candidates.length = 0;
        }
      }
    }

    // CANVAS elements (>= 80x80)
    if (node.tagName === "CANVAS") {
      const w = node.width || node.clientWidth;
      const h = node.height || node.clientHeight;
      if (w >= MIN_QR_DIMENSION && h >= MIN_QR_DIMENSION) {
        stampSig(node, null, null, w, h);
        candidates.push({ element: node, w, h });
        if (candidates.length >= MAX_IMAGES_PER_BATCH) {
          processCandidates(candidates);
          candidates.length = 0;
        }
      }
    }

    // UPI deep links in <a> tags
    if (node.tagName === "A" && node.href) {
      const upiMatch = node.href.match(/upi:\/\/(?:pay|collect|mandate)[^\s<>"']+/i);
      if (upiMatch) {
        stampSig(node, null, node.href, 0, 0);
        candidates.push({ element: node, href: node.href, intentType: upiMatch[0].toUpperCase() });
        if (candidates.length >= MAX_IMAGES_PER_BATCH) {
          processCandidates(candidates);
          candidates.length = 0;
        }
      }
    }

    for (const child of node.children) walk(child);
  }

  walk(document.body);
  if (candidates.length > 0) processCandidates(candidates);
}

// === 4. Three Detection Vectors + background.js communication ===

// Process collected candidates — send each to background.js for analysis
async function processCandidates(candidates) {
  const pageHost = window.location.hostname;
  const intentSource = classifyIntentSource(pageHost);

  for (const cand of candidates) {
    if (cand.element.tagName === "IMG" || cand.element.tagName === "CANVAS") {
      // Vector B: QR decoding — attempt direct canvas read first;
      // on cross-origin taint SecurityError, request FETCH_IMAGE_DATA_URL from background
      await decodeQRCandidate(cand, intentSource);
    } else if (cand.href) {
      // Vector A (UPI deep links) or Vector C (plain-text links)
      // Send to background for full firewall + ML analysis
      await analyzeUpilink(cand, intentSource);
    }
  }
}

// Decode QR from image/canvas candidate
async function decodeQRCandidate(candidate, intentSource) {
  const elem = candidate.element;
  let jsQRResult;

  try {
    if (elem.tagName === "CANVAS") {
      const canvas = elem;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      jsQRResult = jsQR(imageData.data, canvas.width, canvas.height, { inversionAttempts: "dontInvert" });
    } else {
      // <img> element — try drawing to offscreen canvas; on cross-origin SecurityError,
      // we request the image via background.js proxy (FETCH_IMAGE_DATA_URL) and decode there.
      // We DO NOT append the cross-origin img to document.body.
      const img = elem;
      if (img.naturalWidth < MIN_QR_DIMENSION || img.naturalHeight < MIN_QR_DIMENSION) return;

      // Try drawing directly first (same-origin may work)
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      try {
        ctx.drawImage(img, 0, 0);
        jsQRResult = jsQR(
          ctx.getImageData(0, 0, canvas.width, canvas.height).data,
          canvas.width, canvas.height, { inversionAttempts: "dontInvert" }
        );
      } catch (e) {
        // SecurityError: cross-origin tainted — ask background.js for proxy data URL
        // IMPORTANT: we do NOT append newImg to document.body
        chrome.runtime.sendMessage({
          type: "FETCH_IMAGE_DATA_URL",
          imgUrl: img.src
        }).then((result) => {
          if (result.ok && result.dataUrl) {
            // decode the proxied data URL in a clean canvas (never touches original page DOM)
            const proxyImg = new Image();
            proxyImg.src = result.dataUrl;
            // when proxyImg loads, decode and send to background
            proxyImg.onload = () => {
              const c2 = document.createElement("canvas");
              c2.width = proxyImg.naturalWidth;
              c2.height = proxyImg.naturalHeight;
              const c2ctx = c2.getContext("2d");
              c2ctx.drawImage(proxyImg, 0, 0);
              const qr = jsQR(
                c2ctx.getImageData(0, 0, c2.width, c2.height).data,
                c2.width, c2.height, { inversionAttempts: "dontInvert" }
              );
              if (qr && qr.data && qr.data.toLowerCase().startsWith("upi://")) {
                const intentType = qr.data.toUpperCase().includes("MANDATE") ? "MANDATE" :
                                  qr.data.toUpperCase().includes("COLLECT") ? "COLLECT" : "PAY";
                rememberElementForUri(qr.data, elem);
                chrome.runtime.sendMessage({
                  type: "ANALYZE_UPI",
                  upi_uri: qr.data,
                  intent_source: intentSource
                }).catch(() => {});
              }
            };
            // DO NOT append proxyImg to document.body
          }
        });
        return; // don't block further scanning
      }
    }

    if (jsQRResult && jsQRResult.data && jsQRResult.data.toLowerCase().startsWith("upi://")) {
      const intentType = jsQRResult.data.toUpperCase().includes("MANDATE") ? "MANDATE" :
                        jsQRResult.data.toUpperCase().includes("COLLECT") ? "COLLECT" : "PAY";
      await analyzeUpilink({ href: jsQRResult.data, element: elem, intentType, intentSource });
    }
  } catch (e) {
    console.error("QR decode error:", e);
  }
}

// Analyze a UPI URI link / QR decoded result — sends to background.js
// (background.js resolves the tabId from the message sender, so we never
//  reference an out-of-scope `sender` here)
async function analyzeUpilink(linkData, intentSource) {
  const upiUri = linkData.href || linkData;
  // remember which node produced this URI so the badge lands on the right element
  if (linkData && linkData.element) rememberElementForUri(upiUri, linkData.element);
  // Vector C: plain-text upi:// strings matched by content.js regex
  // All detected URIs go through background.js full firewall + ML + Gemini

  chrome.runtime.sendMessage({
    type: "ANALYZE_UPI",
    upi_uri: upiUri,
    intent_source: intentSource
  }).catch(() => {});
}

// === 5. Shadow DOM Overlays, Blur, Badges & Modals ===
// All built with document.createElement + textContent — ZERO innerHTML with API/webpage data.
// overlay.css loaded via chrome.runtime.getURL("overlay.css").

// Maps a detected UPI URI to the DOM node it came from, so the finished
// analysis can badge/blur the exact link or QR that triggered it.
const ELEMENT_BY_URI = new Map();

function rememberElementForUri(uri, element) {
  if (!uri || !element) return;
  ELEMENT_BY_URI.set(uri, element);
  if (ELEMENT_BY_URI.size > 300) {
    ELEMENT_BY_URI.delete(ELEMENT_BY_URI.keys().next().value); // FIFO, keep bounded
  }
}

// Insert overlay CSS into a new Shadow Root (or document head) — once per page load
function loadOverlayCSS() {
  if (!document.getElementById("scamscanner-styles")) {
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = chrome.runtime.getURL("overlay.css");
    link.id = "scamscanner-styles";
    document.head.appendChild(link);
  }
}

// Call on init
setTimeout(loadOverlayCSS, 100);

// Modal / overlay DOM creation helpers (all createElement + textContent)
function el(tag, classes, text) {
  const e = document.createElement(tag);
  if (classes) e.className = classes.join(" ");
  if (text !== undefined) e.textContent = text;
  return e;
}

function addClass(e, c) { if (e) e.classList.add(c); }
function remClass(e, c) { if (e) e.classList.remove(c); }

// Show a badge + optional blur over the element that produced a UPI URI.
// Uses overlay.css classes (.link-badge / .qr-blur-overlay) and is stamped
// data-scamscanner-ui so re-scans can clean it up.
function showBadgeOverElement(targetEl, badgeText, badgeClass, blur) {
  if (targetEl.__scamscannerBadge && targetEl.__scamscannerBadge.isConnected) {
    targetEl.__scamscannerBadge.remove();
  }

  const rect = targetEl.getBoundingClientRect();
  const overlay = el("div", ["scamscanner-ui"], "");
  overlay.dataset.scamscannerUi = "true";
  overlay.style.cssText = `
    position: fixed;
    left: ${rect.left}px; top: ${rect.top}px;
    width: ${rect.width}px; height: ${rect.height}px;
    z-index: 2147483646;
    pointer-events: none;
  `;

  if (blur) {
    const layer = el("div", ["qr-blur-overlay"], "");
    layer.style.cssText = "position:absolute; inset:0; border-radius:8px;";
    overlay.appendChild(layer);
  }

  const badge = el("span", ["link-badge", badgeClass], badgeText);
  overlay.appendChild(badge);

  document.body.appendChild(overlay);
  targetEl.__scamscannerBadge = overlay;
  return overlay;
}

// Apply the finished analysis to the page node that produced it:
// badge (+ blur when blocked) and stamp the data-* attributes the
// click-interception handler needs to open the right intervention.
function applyFindingBadge(finding) {
  if (!finding || !finding.upi_uri) return;
  const target = ELEMENT_BY_URI.get(finding.upi_uri);
  if (!target || !target.isConnected) return;

  const fields = (finding.parsed_upi && finding.parsed_upi.fields) || {};
  let badgeText, badgeClass, blur;

  switch (finding.tier) {
    case "HIGH_BLOCK_ESCROW":
      badgeText = "[BLOCKED]"; badgeClass = "blocked"; blur = true; break;
    case "MEDIUM_PAUSE_30S":
      badgeText = "[CAUTION]"; badgeClass = "caution"; blur = false; break;
    case "LOW_SAFE_HANDOFF":
      badgeText = "[NO KNOWN FLAGS — UNVERIFIED]"; badgeClass = "verified"; blur = false; break;
    default:
      badgeText = "[OFFLINE: LOCAL CHECK ONLY]"; badgeClass = "offline"; blur = false;
  }

  showBadgeOverElement(target, badgeText, badgeClass, blur);

  // Only intercept clicks for the two tiers that require an intervention —
  // a safe handoff must never be blocked.
  if (finding.tier === "HIGH_BLOCK_ESCROW" || finding.tier === "MEDIUM_PAUSE_30S") {
    target.dataset.scamscannerBlocked = "true";
    target.dataset.scamscannerTier = finding.tier;
    target.dataset.scamscannerReason = (finding.triggered_rules || [])[0] || finding.tier;
    target.dataset.scamscannerPa = fields.pa || "";
    target.dataset.scamscannerRisk = String(finding.risk_score || 0);
    target.dataset.scamscannerRiskLevel = finding.risk_level || "";
    target.dataset.scamscannerTxId = finding.transaction_id || "";
  }
}

function removeScannnerUI() {
  const els = document.querySelectorAll('[data-scamscanner-ui="true"]');
  els.forEach(e => e.remove());
}

// Close any intervention modal currently on screen (only one at a time).
function dismissOpenModals() {
  document.querySelectorAll(".escrow-modal").forEach((m) => m.remove());
}

// HIGH_BLOCK_ESCROW: BLOCK / CRITICAL / >0.75 / blacklisted
function openHighBlockEscrowModal(reasonData) {
  // reasonData includes: primaryReason, rawPa, strippedPn, suspiciousCharCodepoints,
  // triggeredRules, geminiSummary, mlSummary
  removeScannnerUI();
  loadOverlayCSS();
  dismissOpenModals();

  const modal = el("div", ["escrow-modal"], "");
  modal.dataset.tier = "HIGH_BLOCK_ESCROW";
  modal.style.cssText = `
    position: fixed; inset: 0; background: rgba(0,0,0,0.7); z-index: 2147483647;
    display: flex; align-items: center; justify-content: center; backdrop-filter: blur(4px);
  `;

  // content card
  const card = el("div", ["modal-content"], "");
  card.style.cssText = `
    background: #12121a; border: 1px solid #374151; border-radius: 16px;
    padding: 32px; width: 90%; max-width: 500px; color: #f9fafb; text-align: center;
  `;

  // section: stripped payee notice
  const section1 = el("div", ["section"], "");
  const stripped = el("div", ["stripped-notice"], reasonData.strippedNotice || "");
  section1.appendChild(stripped);

  // section: raw VPA
  const section2 = el("div", ["section"], "");
  const rawLabel = el("h3", ["section-title"], "Raw Payee VPA");
  const rawPa = el("p", ["raw-pa"], reasonData.rawPa || "—");
  section2.appendChild(rawLabel);
  section2.appendChild(rawPa);

  // section: Unicode codepoints from vpa_validation.suspicious_characters
  const section3 = el("div", ["section"], "");
  if (reasonData.suspiciousCharCodepoints && reasonData.suspiciousCharCodepoints.length) {
    const codeLabel = el("h3", ["section-title"], "Suspicious Unicode Codepoints");
    const codeList = el("ul", [], "");
    reasonData.suspiciousCharCodepoints.forEach(code => {
      const li = el("li", [], `U+${code.codepoint.toString(16).toUpperCase()} ${code.name}`);
      const tooltip = el("span", ["tooltip"], `(🡱 ${code.reason})`);
      li.appendChild(tooltip);
      codeList.appendChild(li);
    });
    section3.appendChild(codeLabel);
    section3.appendChild(codeList);
  }

  // section: triggered rules
  const section4 = el("div", ["section"], "");
  const rulesLabel = el("h3", ["section-title"], "Triggered Rules");
  const rulesList = el("ul", [], "");
  (reasonData.triggeredRules || []).forEach(r => {
    const li = el("li", [], r);
    rulesList.appendChild(li);
  });
  section4.appendChild(rulesLabel);
  section4.appendChild(rulesList);

  // section: ML / Gemini / SHAP summary
  const section5 = el("div", ["section"], "");
  const summaryLabel = el("h3", ["section-title"], "Risk Summary");
  const summaryText = el("p", [], reasonData.geminiSummary || reasonData.mlSummary || "—");
  section5.appendChild(summaryLabel);
  section5.appendChild(summaryText);

  // buttons
  const btnsDiv = el("div", [], "");
  btnsDiv.style.cssText = "margin-top: 24px; display: flex; justify-content: center; gap: 8px;";

  const btnCancel = el("button", ["btn-secondary"], "Cancel / Stay Safe");
  const btnReport = el("button", ["btn-primary"], "Report to Forum");
  const btnDossier = el("button", ["btn-secondary"], "Open 1930 Dossier");

  btnCancel.style.cssText = "padding: 8px 16px; border: none; border-radius: 6px; background: #374151; color: #f9fafb; cursor: pointer;";
  btnReport.style.cssText = "padding: 8px 16px; border: none; border-radius: 6px; background: #10b981; color: white; cursor: pointer;";
  btnDossier.style.cssText = "padding: 8px 16px; border: none; border-radius: 6px; background: #374151; color: #f9fafb; cursor: pointer;";

  // Report to Forum inline click (will be handled by background message later)
  btnReport.addEventListener("click", () => {
    // dispatch to background for SUBMIT_REPORT
    chrome.runtime.sendMessage({
      type: "SHOW_REPORT_FORM",
      vpa: reasonData.rawPa,
      tier: "HIGH_BLOCK_ESCROW"
    });
  });

  // Open 1930 Dossier
  const portalBase = typeof globalThis !== "undefined" && globalThis.ScamScannerConfig && globalThis.ScamScannerConfig.DEFAULTS
    ? globalThis.ScamScannerConfig.DEFAULTS.portalBaseUrl : "http://localhost:3000";
  btnDossier.addEventListener("click", () => {
    const vpa = reasonData.rawPa || "unknown";
    const amount = reasonData.amount || "—";
    const txId = reasonData.transactionId || "—";
    const url = `${portalBase}/report-1930?vpa=${vpa}&amount=${amount}&tx_id=${txId}`;
    chrome.windows.create({ url, focused: true });
  });

  btnCancel.addEventListener("click", () => { modal.remove(); });

  card.appendChild(section1); card.appendChild(section2);
  card.appendChild(section3); card.appendChild(section4);
  card.appendChild(section5);
  card.appendChild(btnsDiv);
  modal.appendChild(card);
  document.body.appendChild(modal);
}

// MEDIUM_PAUSE_30S: WARN / 0.40–0.75
function openMediumPauseModal(reasonData) {
  // reasonData: riskScore, riskLevel, rawPa, explanations, intentSource
  removeScannnerUI();
  loadOverlayCSS();
  dismissOpenModals();

  const modal = el("div", ["escrow-modal"], "");
  modal.dataset.tier = "MEDIUM_PAUSE_30S";
  modal.style.cssText = `
    position: fixed; inset: 0; background: rgba(0,0,0,0.7); z-index: 2147483647;
    display: flex; align-items: center; justify-content: center; backdrop-filter: blur(4px);
  `;

  const card = el("div", ["modal-content"], "");
  card.style.cssText = `
    background: #12121a; border: 1px solid #374151; border-radius: 16px;
    padding: 32px; width: 90%; max-width: 420px; color: #f9fafb; text-align: center;
  `;

  const title = el("h2", [], "CAUTION: Verify Payee");
  const desc = el("p", [], `Risk score: ${reasonData.riskScore.toFixed(3)}. ${reasonData.riskLevel}.`);
  const warning = el("p", [], "Are you on a phone call with someone instructing you to scan this QR or claim a refund?");

  const countdownContainer = el("div", [], "");
  const countdown = el("div", ["countdown"], "30");
  countdownContainer.appendChild(countdown);

  const proceedBtn = el("button", ["btn-primary"], "I understand the risk — Open UPI App");
  proceedBtn.disabled = true; // disabled until countdown reaches 0

  const btnCancel = el("button", ["btn-secondary"], "Stay Safe");

  // Countdown logic
  let remaining = 30;
  const intervalId = setInterval(() => {
    remaining--;
    countdown.textContent = remaining;
    if (remaining <= 0) {
      clearInterval(intervalId);
      proceedBtn.disabled = false;
    }
  }, 1000);

  proceedBtn.addEventListener("click", () => {
    clearInterval(intervalId);
    // allow handoff (in a real implementation, this would trigger the UPI app intent)
    modal.remove();
  });

  btnCancel.addEventListener("click", () => {
    clearInterval(intervalId);
    modal.remove();
  });

  card.appendChild(title); card.appendChild(desc);
  card.appendChild(warning); card.appendChild(countdownContainer);
  card.appendChild(proceedBtn); card.appendChild(btnCancel);
  modal.appendChild(card);
  document.body.appendChild(modal);
}

// LOW_SAFE_HANDOFF: ALLOW & <0.40 (shown as subtle badge only, no modal block)
function showLowSafeBadge(targetEl) {
  // Just add a subtle green badge via CSS — no click interception, clean handoff
  const existing = targetEl.querySelector('.scamscanner-badge-ver');
  if (existing) return;
  const badge = el("span", ["pill-verified", "scamscanner-badge-ver"], "[VERIFIED SOURCE RECORD]");
  badge.style.cssText = `
    position: absolute; top: 6px; left: 6px; padding: 2px 6px; border-radius: 10px;
    background: #10b981; color: white; font-size: 0.65rem; font-weight: 600;
  `;
  targetEl.appendChild(badge);
}

// OFFLINE_LOCAL_CHECK: backend unreachable — run local pre-parser so COLLECT/MANDATE still warned/blocked
function showOfflineBadge(targetEl) {
  const existing = targetEl.querySelector('.scamscanner-badge-offline');
  if (existing) return;
  const badge = el("span", ["pill-blocked", "scamscanner-badge-offline"], "[OFFLINE: LOCAL CHECK ONLY]");
  badge.style.cssText = `
    position: absolute; top: 6px; left: 6px; padding: 2px 6px; border-radius: 10px;
    background: #f59e0b; color: #1a1a1a; font-size: 0.65rem; font-weight: 600;
  `;
  targetEl.appendChild(badge);
}

// === 6. Click Interception (Capture Phase) ===
document.addEventListener("click", function handler(event) {
  // handle clicks on our own flagged elements
  const flagged = event.target.closest('[data-scamscanner-blocked]');
  if (flagged) {
    event.preventDefault();
    event.stopPropagation();
    const reason = flagged.dataset.scamscannerBlockedReason || "UNKNOWN";
    // determine tier from the flagged element's data
    const tier = flagged.dataset.scamscannerTier;
    if (tier === "HIGH_BLOCK_ESCROW") {
      openHighBlockEscrowModal({ rawPa: flagged.dataset.scamscannerPa || "—", strippedNotice: flagged.dataset.scamscannerPnStripped || "", suspiciousCharCodepoints: [], triggeredRules: [], geminiSummary: "Blocked by ScamScanner", mlSummary: "—", transactionId: flagged.dataset.scamscannerTxId || "—", amount: flagged.dataset.scamscannerAmount || "—" });
    } else if (tier === "MEDIUM_PAUSE_30S") {
      openMediumPauseModal({ riskScore: parseFloat(flagged.dataset.scamscannerRisk || "0"), riskLevel: flagged.dataset.scamscannerRiskLevel || "MEDIUM", rawPa: flagged.dataset.scamscannerPa || "—", explanations: [] });
    }
  }
}, true);

// === 7. RESCAN_TAB handler (from popup) ===
chrome.runtime.onMessage.addListener((message, sender) => {
  if (message.type === "RESCAN_TAB") {
    // clear scan signatures (do NOT remove the page's own elements!),
    // drop our badges/UI, forget cached element mappings, re-run the scan
    document.querySelectorAll("[data-scamscanner-sig]").forEach((e) => e.removeAttribute("data-scamscanner-sig"));
    SCAN_SIGNATURE_CACHE.clear();
    ELEMENT_BY_URI.clear();
    removeScannnerUI();
    document.querySelectorAll(".escrow-modal").forEach((m) => m.remove());
    scanNodeBatch([]);
  }
  if (message.type === "ANALYZE_RESULT") {
    // receive analysis result from background and open appropriate modal
    const finding = message.finding;
    if (!finding || !finding.tier) return true;

    const existing = document.querySelector(".escrow-modal");
    if (existing) {
      // never downgrade an open 4-hour escrow warning to a milder one
      const existingTier = existing.dataset && existing.dataset.tier;
      if (existingTier === "HIGH_BLOCK_ESCROW" && finding.tier !== "HIGH_BLOCK_ESCROW") return true;
      existing.remove();
    }

    const vpaValidation = finding.vpa_validation || (finding.parsed_upi && finding.parsed_upi.vpa_validation);
    const strippedNotice =
      finding.parsed_upi && finding.parsed_upi.pn_trusted === false && finding.parsed_upi.fields
        ? 'Untrusted display name stripped: "' + (finding.parsed_upi.fields.pn || "") + '"'
        : null;

    if (finding.tier === "HIGH_BLOCK_ESCROW") {
      openHighBlockEscrowModal({
        rawPa: (finding.parsed_upi && finding.parsed_upi.fields && finding.parsed_upi.fields.pa) || "—",
        strippedNotice: strippedNotice,
        suspiciousCharCodepoints: (vpaValidation && vpaValidation.suspicious_characters
          ? vpaValidation.suspicious_characters.map((c) => ({
              codepoint: c.codepoint,
              name: c.unicode_name,
              reason: c.reason
            }))
          : []) || [],
        triggeredRules: finding.triggered_rules || [],
        geminiSummary: (finding.gemini_intelligence && finding.gemini_intelligence.explanation) ||
          "Heuristic — does not verify account ownership",
        mlSummary: finding.ml_prediction && finding.ml_prediction.status === "SCORED"
          ? (finding.ml_prediction.fraud_probability !== undefined && finding.ml_prediction.fraud_probability !== null
              ? finding.ml_prediction.fraud_probability.toFixed(3)
              : "—") + " fraud probability"
          : "SKIPPED: " + ((finding.ml_prediction && finding.ml_prediction.missing_features) || []).join(", "),
        transactionId: finding.transaction_id || "—",
        amount: (finding.parsed_upi && finding.parsed_upi.fields && finding.parsed_upi.fields.am) || "—"
      });
    } else if (finding.tier === "MEDIUM_PAUSE_30S") {
      openMediumPauseModal({
        riskScore: Number(finding.risk_score) || 0,
        riskLevel: finding.risk_level || "MEDIUM",
        rawPa: (finding.parsed_upi && finding.parsed_upi.fields && finding.parsed_upi.fields.pa) || "—",
        explanations: finding.explanations || []
      });
    }
    // LOW_SAFE_HANDOFF: badge only — never block a safe handoff.
    // Applied LAST: the modal openers call removeScannnerUI() which would
    // otherwise wipe a badge we had already placed.
    applyFindingBadge(finding);
  }
  return true;
});

// Start everything on load
setTimeout(() => {
  if (document.readyState === "complete") onLoad();
  else document.addEventListener("DOMContentLoaded", onLoad);
}, 100);