// shared/config.js — Defaults, host→intent_source mapper, ScamCategory list, storage keys
// Attach helpers to globalThis.ScamScannerConfig (NOT export, for classic content scripts)

/** Get intent source for current page */
globalThis.ScamScannerConfig = globalThis.ScamScannerConfig || {};

// Host to intent_source mapper (see spec Section 5, Discrepancy #3)
globalThis.ScamScannerConfig.INTENT_SOURCE_MAPPER = {
  "web.whatsapp.com": "whatsapp_web",
  "web.telegram.org": "telegram_web",
  "mail.google.com": "email_webmail",
  "outlook.live.com": "email_webmail",
  "outlook.office.com": "email_webmail",
  "mail.yahoo.com": "email_webmail",
  "mail.proton.me": "email_webmail",
  "mail.googlemail.com": "email_webmail"
};

/** Get intent source for current page */
globalThis.ScamScannerConfig.getIntentSource = function getIntentSource() {
  const hostname = typeof window !== 'undefined' ? window.location.hostname : '';
  return globalThis.ScamScannerConfig.INTENT_SOURCE_MAPPER[hostname] || "chrome_dom";
};

// ScamCategory enum (exact values from /api/v1/threat-intelligence/reports)
globalThis.ScamScannerConfig.SCAM_CATEGORIES = [
  "PHISHING",
  "QR_SCAM",
  "DIGITAL_ARREST",
  "FAKE_KYC",
  "FAKE_REFUND",
  "TASK_SCAM",
  "IMPERSONATION",
  "COLLECT_REQUEST",
  "MANDATE_SCAM",
  "OTHER"
];

// Storage keys
globalThis.ScamScannerConfig.STORAGE_KEYS = {
  apiBaseUrl: "apiBaseUrl",
  portalBaseUrl: "portalBaseUrl",
  apiKey: "apiKey",
  autoScanEnabled: "autoScanEnabled",
  demoOverrides: "demoOverrides"
};

// Default settings
globalThis.ScamScannerConfig.DEFAULTS = {
  apiBaseUrl: "http://127.0.0.1:8000",
  portalBaseUrl: "http://localhost:3000",
  apiKey: "",
  autoScanEnabled: true,
  demoOverrides: {
    enabled: false,
    amount: "",
    is_new_vpa: false,
    sim_changed_24h: false,
    is_new_device: false,
    is_odd_hour: false
  }
};

/**
 * parseUpiiUri() — Extract fields from upi:// URIs
 * CRITICAL FIXES:
 * - Split on the first ? (NOT .slice(8))
 * - Do NOT lowercase the whole URI before decoding pn/pa
 * - Only lowercase the scheme/intent and param keys, and lowercase pa separately
 * - VPA regex: /^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$/ (NO dot after @)
 */
globalThis.ScamScannerConfig.parseUpiiUri = function parseUpiiUri(uri) {
  const result = {
    is_valid: false,
    intent_type: null,
    fields: {},
    vpa_syntactically_valid: false,
    ownership_verified: false,
    pn_trusted: false,
    warnings: [],
    classification_status: "unknown"
  };

  if (!uri || typeof uri !== "string") return result;

  // Split on the first ? to separate scheme from params
  const splitIdx = uri.indexOf('?');
  if (splitIdx === -1) return result; // No ? found, not a UPI URI

  const scheme = uri.slice(0, splitIdx).toLowerCase(); // only lowercase the scheme
  const pairString = uri.slice(splitIdx + 1); // keep params as-is (preserve pn/pn case)

  // Check intent type by matching the scheme
  if (scheme === "upi://pay") {
    result.intent_type = "PAY";
  } else if (scheme === "upi://collect") {
    result.intent_type = "COLLECT";
  } else if (scheme === "upi://mandate") {
    result.intent_type = "MANDATE";
  } else {
    return result; // Not a recognized UPI URI scheme
  }

  result.is_valid = true;

  // Parse key-value pairs from the query string
  // Split on & first, then on the first = for each pair
  const pairs = pairString.split('&');
  const fieldMap = {};

  for (const pair of pairs) {
    // Split on the first = only
    const eqIdx = pair.indexOf('=');
    if (eqIdx === -1) continue; // malformed pair, skip
    const key = pair.slice(0, eqIdx);
    const value = pair.slice(eqIdx + 1);
    // Lowercase param keys for matching, but preserve decoded value
    const lowerKey = key.toLowerCase();
    let decodedValue = decodeURIComponent(value || "");
    // Lowercase pa separately (per spec)
    if (lowerKey === "pa") decodedValue = decodedValue.toLowerCase();
    if (lowerKey === "pn") {
      // pn value kept as-is (display name case preserved), but flag as untrusted
      decodedValue = decodeURIComponent(value || "");
    }
    if (key) fieldMap[lowerKey] = decodedValue;
  }

  result.fields = fieldMap;

  // Extract VPA from pa field — NEW regex: NO dot after @
  // /^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$/
  if (fieldMap.pa) {
    const vpaRegex = /^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$/;
    result.vpa_syntactically_valid = vpaRegex.test(fieldMap.pa);
  }

  // Check for pn (payee display name) — never trust from URI alone
  if (fieldMap.pn) {
    result.pn_trusted = false; // Never trust pn from URI alone
  }

  // Check for amount
  if (fieldMap.am) {
    result.fields.am = parseFloat(fieldMap.am);
  }

  // Warnings based on intent type
  if (result.intent_type === "MANDATE") {
    result.warnings.push("HIGH_CAUTION_INTENT:MANDATE");
  }
  if (result.intent_type === "COLLECT") {
    result.warnings.push("UNTRUSTED_PAYEE_DISPLAY_NAME");
  }

  return result;
};

/**
 * buildUpiiUri() — Safe upi:// URI constructor from parts
 */
globalThis.ScamScannerConfig.buildUpiiUri = function buildUpiiUri(fields) {
  const base = "upi://pay?";
  const params = [];
  if (fields.pa) params.push(`pa=${encodeURIComponent(fields.pa)}`);
  if (fields.am) params.push(`am=${fields.am}`);
  if (fields.cu) params.push(`cu=${fields.cu}`);
  return base + params.join("&");
};