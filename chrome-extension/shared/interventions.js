// shared/interventions.js — 3-tier intervention mapper & local offline UPI URI pre-parser
// Attach helpers to globalThis.ScamScannerInterventions (NOT export, for classic content scripts)

globalThis.ScamScannerInterventions = globalThis.ScamScannerInterventions || {};

/**
 * Maps backend risk_score / risk_level / firewall_decision to client-side intervention tier.
 * Always display the exact backend fields verbatim, and derive the client-side
 * intervention UI using the deterministic order from the spec.
 */
globalThis.ScamScannerInterventions.mapInterventionTier = function mapInterventionTier(riskScore, riskLevel, firewallDecision, reputationIsBlacklisted) {
  // Priority 1: BLOCK / CRITICAL / >0.75 / blacklisted
  if (firewallDecision === "BLOCK" || riskLevel === "CRITICAL" || riskScore > 0.75 || reputationIsBlacklisted) {
    return {
      tier: "HIGH_BLOCK_ESCROW",
      badgeClass: "blocked",
      displayReason: "BLOCKED"
    };
  }

  // Priority 2: WARN / MEDIUM (0.40-0.75)
  if (firewallDecision === "WARN" || (riskScore >= 0.40 && riskScore <= 0.75)) {
    return {
      tier: "MEDIUM_PAUSE_30S",
      badgeClass: "caution",
      displayReason: "CAUTION"
    };
  }

  // Priority 3: ALLOW / LOW (<0.40)
  if (firewallDecision === "ALLOW" && riskScore < 0.40) {
    if (reputationIsBlacklisted === true) {
      // Should not happen, but be safe
      return globalThis.ScamScannerInterventions.mapInterventionTier(riskScore, riskLevel, firewallDecision, true);
    }
    return {
      tier: "LOW_SAFE_HANDOFF",
      badgeClass: "verified",
      displayReason: "LOW_SAFE"
    };
  }

  // Priority 4: Offline local check (backend unreachable / timeout)
  return {
    tier: "OFFLINE_LOCAL_CHECK",
    badgeClass: "offline",
    displayReason: "OFFLINE"
  };
};

/**
 * Returns the honest payee display label following the strict pn sanitization rule:
 * - If parsedUpi.pn_trusted is false (NOT parsedUpi.fields.pn_trusted):
 *   NEVER render pn as the merchant title!
 *   Always show the raw payee VPA (parsedUpi.pa) as primary recipient identity.
 *   Display a muted strikethrough/warning line: Untrusted display name stripped: "<pn>"
 * - If vpa_validation.suspicious_characters is non-empty, render those exact characters
 *   visually highlighted using safe DOM nodes (createElement + textContent).
 */
globalThis.ScamScannerInterventions.getHonestPayeeLabel = function getHonestPayeeLabel(parsedUpi) {
  if (!parsedUpi || !parsedUpi.pn_trusted !== undefined ? parsedUpi.pn_trusted === false : false) {
    // parsedUpi.pn_trusted is false OR undefined when not present/trusted
    // Actually check: if pn exists and pn_trusted is explicitly false
    const pn = parsedUpi.fields ? parsedUpi.fields.pn : null;
    if (pn) {
      const pa = parsedUpi.fields ? parsedUpi.fields.pa : "Unknown VPA";
      return {
        primaryVpa: pa,
        strippedNotice: `Untrusted display name stripped: "${pn}"`,
        pnValue: pn
      };
    }
  }

  // No pn or pn is trusted - show primary VPA
  const pa = parsedUpi.fields ? parsedUpi.fields.pa : "Unknown VPA";
  return {
    primaryVpa: pa,
    strippedNotice: null,
    pnValue: null
  };
};

/**
 * determines the overlay badge class and display text based on reputation and brand analysis.
 * Returns { badgeClass, badgeText, secondaryText }.
 */
globalThis.ScamScannerInterventions.getBadgeInfo = function getBadgeInfo(reputation, brandAnalysis) {
  const { is_blacklisted, classification, source_verified } = reputation || {};
  const { matched_brand, similarity_score, status: brandStatus } = brandAnalysis || {};

  // Check for blacklisted first (highest priority)
  if (is_blacklisted) {
    return {
      badgeClass: "blocked",
      badgeText: "[BLOCKED]",
      secondaryText: "Known scam VPA - community reported"
    };
  }

  // High brand similarity (>= 82%) - caution
  if (similarity_score !== undefined && similarity_score >= 82) {
    const brandName = matched_brand || "Unknown";
    const similarityPct = typeof similarity_score === "number" ? `${similarity_score.toFixed(1)}%` : "?%";
    return {
      badgeClass: "caution",
      badgeText: `[CAUTION: BRAND IMPERSONATION]`,
      secondaryText: `Matched brand: ${brandName} (${similarityPct} similarity)`
    };
  }

  // Verified source record
  if (source_verified) {
    return {
      badgeClass: "verified",
      badgeText: "[VERIFIED SOURCE RECORD]",
      secondaryText: "Payee verified in source registry"
    };
  }

  // No known flags - unverified
  return {
    badgeClass: "unverified",
    badgeText: "[NO KNOWN FLAGS — UNVERIFIED]",
    secondaryText: "Risk score from backend analysis applies"
  };
};

/**
 * Returns the intervention tier string and count text for the toolbar badge.
 */
globalThis.ScamScannerInterventions.getBadgeCountText = function getBadgeCountText(tiers) {
  const counts = { HIGH_BLOCK_ESCROW: 0, MEDIUM_PAUSE_30S: 0, LOW_SAFE_HANDOFF: 0, OFFLINE_LOCAL_CHECK: 0 };
  for (const tier of tiers) {
    if (counts[tier] !== undefined) counts[tier]++;
  }

  if (counts.HIGH_BLOCK_ESCROW > 0) return counts.HIGH_BLOCK_ESCROW;
  if (counts.MEDIUM_PAUSE_30S > 0) return `M${counts.MEDIUM_PAUSE_30S}`;
  if (counts.LOW_SAFE_HANDOFF > 0) return "OK";
  return "";
};