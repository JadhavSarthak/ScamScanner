"""Single source of truth for ML feature schema, normalization, and brand similarity.

Both offline training (`ml_training/`) and online serving (`app/core/ml_inference.py`)
MUST import `FEATURE_NAMES` and `build_feature_vector` from this module to prevent
train/serve skew.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np

try:
    from rapidfuzz import fuzz, process  # type: ignore

    _HAS_RAPIDFUZZ = True
except ImportError:  # pragma: no cover - fallback for lightweight environments
    import difflib

    _HAS_RAPIDFUZZ = False


# Ordered feature contract fed into LightGBM & ONNX Runtime.
# Indices MUST never be reordered without retraining & re-exporting the model.
FEATURE_NAMES: tuple[str, ...] = (
    "amount",                      # INR transaction amount
    "is_new_vpa",                  # 1 if payer has never paid this VPA before
    "vpa_brand_similarity_score",  # [0, 1] homoglyph-normalized similarity to known Indian brands
    "is_collect_or_mandate",       # 1 if upi://collect or upi://mandate (AutoPay)
    "intent_source_risk",          # [0, 1] referrer risk (0.0 trusted, 0.7 SMS/email, 0.9 chat)
    "txns_last_60s",               # Outbound txns in Redis 60s sliding window
    "unique_receivers_60s",        # Distinct receiver VPAs in Redis 60s window
    "passthrough_delta_sec",       # Seconds since inbound >80% credit (3600.0 = none)
    "is_odd_hour",                 # 1 if 00:00–05:00 local/IST
    "sim_changed_24h",             # 1 if SIM swap detected in past 24 hours
    "is_new_device",               # 1 if unrecognized device fingerprint
    "is_verified_merchant",        # 1 if valid 4-digit MCC + verified NPCI signature
)

# Risk tier thresholds matching the ecosystem specification
LOW_RISK_THRESHOLD: float = 0.40
HIGH_RISK_THRESHOLD: float = 0.75

# Default sentinel values when an upstream signal is unavailable
DEFAULT_PASSTHROUGH_DELTA_SEC: float = 3600.0
MAX_PASSTHROUGH_DELTA_SEC: float = 3600.0
MAX_AMOUNT_INR: float = 500_000.0

# Human-readable labels for SHAP explanations & 1930 PDF dossiers
FEATURE_LABELS: dict[str, str] = {
    "amount": "Transaction Amount (INR)",
    "is_new_vpa": "Recipient VPA Familiarity",
    "vpa_brand_similarity_score": "Brand Homoglyph / Lookalike Match",
    "is_collect_or_mandate": "Payment Request Type",
    "intent_source_risk": "Intent Source Context",
    "txns_last_60s": "Outbound Velocity (60s)",
    "unique_receivers_60s": "Distinct Receivers (60s)",
    "passthrough_delta_sec": "Funds Pass-Through Speed",
    "is_odd_hour": "Transaction Hour",
    "sim_changed_24h": "SIM Swap Status (<24h)",
    "is_new_device": "Device Trust Status",
    "is_verified_merchant": "Merchant Verification Status",
}


def format_shap_label(feature: str, value: float, shap_value: float) -> str:
    """Return a crisp, direction-accurate human label for a SHAP contribution."""
    if feature == "is_verified_merchant":
        return "Verified Merchant (Valid MCC)" if value >= 0.5 else "Unverified Merchant / P2P Account"
    if feature == "is_new_vpa":
        return "First-Time / New Recipient VPA" if value >= 0.5 else "Known / Previously Paid VPA"
    if feature == "is_collect_or_mandate":
        return "COLLECT / AutoPay MANDATE Request" if value >= 0.5 else "Direct Push Payment (upi://pay)"
    if feature == "is_odd_hour":
        return "Odd-Hour Transaction (00:00–05:00)" if value >= 0.5 else "Normal Daytime Hour"
    if feature == "sim_changed_24h":
        return "Recent SIM Swap (<24h)" if value >= 0.5 else "No Recent SIM Swap"
    if feature == "is_new_device":
        return "Unrecognized / New Device" if value >= 0.5 else "Known Trusted Device"
    if feature == "intent_source_risk":
        if value >= 0.65:
            return "Untrusted Chat / SMS / Email Link"
        if value >= 0.30:
            return "Browser / Webview Payment Link"
        return "Trusted In-App Camera / Direct Scan"
    if feature == "passthrough_delta_sec":
        return "Rapid Funds Pass-Through (<60s)" if value < 120 else "Normal Account Holding Time"
    if feature == "vpa_brand_similarity_score":
        if value >= 0.75:
            return "High Brand Homoglyph / Lookalike Match"
        if value >= 0.55:
            return "Moderate Brand Name Similarity"
        return "Low Brand Similarity"
    if feature == "txns_last_60s":
        return "High Outbound Velocity (60s)" if value >= 3 else "Normal Outbound Velocity"
    if feature == "unique_receivers_60s":
        return "Rapid Mule Fan-Out (60s)" if value >= 3 else "Normal Receiver Count"
    if feature == "amount":
        return f"Transaction Amount (INR {value:,.0f})"
    return FEATURE_LABELS.get(feature, feature)

# Android calling-package / web referrer risk scores
INTENT_SOURCE_RISK_MAP: dict[str, float] = {
    "in_app_camera": 0.05,
    "verified_merchant_app": 0.05,
    "direct_paste": 0.25,
    "chrome_extension": 0.35,
    "browser": 0.45,
    "com.android.chrome": 0.45,
    "email": 0.65,
    "com.google.android.gm": 0.65,
    "sms": 0.75,
    "com.google.android.apps.messaging": 0.75,
    "whatsapp": 0.88,
    "com.whatsapp": 0.88,
    "com.whatsapp.w4b": 0.85,
    "telegram": 0.92,
    "org.telegram.messenger": 0.92,
    "unknown": 0.70,
}

# Unicode & leetspeak homoglyph normalization table (covers common UPI spoofs)
_HOMOGLYPH_MAP = str.maketrans(
    {
        # Digits -> letters
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        # Common Cyrillic lookalikes
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0456": "i",  # і
        "\u0455": "s",  # ѕ
        "\u04bb": "h",  # һ
        # Common Greek lookalikes
        "\u03b1": "a",  # α
        "\u03b5": "e",  # ε
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
    }
)

DEFAULT_BRANDS_PATH = Path(__file__).resolve().parent.parent / "data" / "top_10k_brands.json"


def normalize_vpa_handle(vpa: str) -> str:
    """Strip PSP handle (@okaxis, @ybl, etc.), normalize Unicode/homoglyphs, and clean."""
    if not vpa:
        return ""
    local_part = vpa.split("@", 1)[0].strip().lower()
    # Decompose accented characters to base ASCII where possible
    decomposed = unicodedata.normalize("NFKD", local_part)
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    de_homoglyphed = ascii_folded.translate(_HOMOGLYPH_MAP)
    return re.sub(r"[^a-z0-9]", "", de_homoglyphed)


class BrandSimilarityScorer:
    """Fast homoglyph-aware similarity matcher against known Indian brands."""

    def __init__(self, brands_path: Path | str | None = None) -> None:
        path = Path(brands_path) if brands_path else DEFAULT_BRANDS_PATH
        with path.open("r", encoding="utf-8") as f:
            payload = json.load(f)

        brands: set[str] = set()
        for category_brands in payload.get("categories", {}).values():
            for brand in category_brands:
                norm = normalize_vpa_handle(brand)
                if len(norm) >= 2:
                    brands.add(norm)

        self.brands: list[str] = sorted(brands)
        self.scam_keywords: list[str] = [
            normalize_vpa_handle(kw) for kw in payload.get("scam_keywords", []) if kw
        ]

    def score(self, vpa: str) -> tuple[float, str | None, list[str]]:
        """Return (similarity_score in [0, 1], closest_brand, matched_scam_keywords)."""
        cleaned = normalize_vpa_handle(vpa)
        if not cleaned:
            return 0.0, None, []

        # Strip common scam suffixes before brand matching so 'besc0mrefund' -> 'bescom'
        matched_keywords = [kw for kw in self.scam_keywords if kw and kw in cleaned]
        core = cleaned
        for kw in sorted(matched_keywords, key=len, reverse=True):
            core = core.replace(kw, "")
        candidate = core if len(core) >= 2 else cleaned

        best_brand: str | None = None
        best_score = 0.0

        # Exact match or substring match against meaningful brands (>= 4 chars)
        if candidate in self.brands:
            best_brand = candidate
            best_score = 1.0
        elif _HAS_RAPIDFUZZ:
            match = process.extractOne(candidate, self.brands, scorer=fuzz.ratio)
            if match is not None:
                best_brand = str(match[0])
                best_score = float(match[1]) / 100.0
            # Also check partial match for longer strings embedding a brand (e.g., 'officialhdfcbank1')
            for brand in self.brands:
                if len(brand) >= 4 and brand in cleaned:
                    partial = 0.92 if matched_keywords else 0.85
                    if partial > best_score:
                        best_score = partial
                        best_brand = brand
        else:
            for brand in self.brands:
                ratio = difflib.SequenceMatcher(None, candidate, brand).ratio()
                if len(brand) >= 4 and brand in cleaned:
                    ratio = max(ratio, 0.92 if matched_keywords else 0.85)
                if ratio > best_score:
                    best_score = ratio
                    best_brand = brand

        # Mild boost when a known scam keyword co-occurs with a moderately close brand
        if matched_keywords and best_score >= 0.65:
            best_score = min(1.0, best_score + 0.06)

        return round(float(np.clip(best_score, 0.0, 1.0)), 4), best_brand, matched_keywords


def resolve_intent_source_risk(source: str | float | int | None) -> float:
    """Convert an Android package name, referrer tag, or numeric value into [0, 1]."""
    if source is None:
        return INTENT_SOURCE_RISK_MAP["unknown"]
    if isinstance(source, (int, float)):
        return float(np.clip(source, 0.0, 1.0))
    key = str(source).strip().lower()
    if key in INTENT_SOURCE_RISK_MAP:
        return INTENT_SOURCE_RISK_MAP[key]
    for pattern, risk in INTENT_SOURCE_RISK_MAP.items():
        if pattern in key:
            return risk
    return INTENT_SOURCE_RISK_MAP["unknown"]


def build_feature_dict(raw: Mapping[str, Any]) -> dict[str, float]:
    """Normalize and validate an incoming feature mapping with safe defaults."""
    amount = float(np.clip(float(raw.get("amount", 0.0)), 0.0, MAX_AMOUNT_INR))
    is_new_vpa = float(1 if raw.get("is_new_vpa", 0) else 0)
    brand_sim = float(np.clip(float(raw.get("vpa_brand_similarity_score", 0.0)), 0.0, 1.0))
    is_collect = float(1 if raw.get("is_collect_or_mandate", 0) else 0)
    intent_risk = resolve_intent_source_risk(raw.get("intent_source_risk", 0.05))
    txns_60s = float(max(0.0, float(raw.get("txns_last_60s", 0.0))))
    uniq_60s = float(max(0.0, float(raw.get("unique_receivers_60s", 0.0))))
    # Distinct receivers cannot logically exceed total transactions
    if txns_60s > 0:
        uniq_60s = min(uniq_60s, txns_60s)
    passthrough = raw.get("passthrough_delta_sec", DEFAULT_PASSTHROUGH_DELTA_SEC)
    passthrough_sec = (
        DEFAULT_PASSTHROUGH_DELTA_SEC
        if passthrough is None
        else float(np.clip(float(passthrough), 0.0, MAX_PASSTHROUGH_DELTA_SEC))
    )
    is_odd_hour = float(1 if raw.get("is_odd_hour", 0) else 0)
    sim_changed = float(1 if raw.get("sim_changed_24h", 0) else 0)
    is_new_device = float(1 if raw.get("is_new_device", 0) else 0)
    is_verified_merchant = float(1 if raw.get("is_verified_merchant", 0) else 0)

    return {
        "amount": amount,
        "is_new_vpa": is_new_vpa,
        "vpa_brand_similarity_score": brand_sim,
        "is_collect_or_mandate": is_collect,
        "intent_source_risk": intent_risk,
        "txns_last_60s": txns_60s,
        "unique_receivers_60s": uniq_60s,
        "passthrough_delta_sec": passthrough_sec,
        "is_odd_hour": is_odd_hour,
        "sim_changed_24h": sim_changed,
        "is_new_device": is_new_device,
        "is_verified_merchant": is_verified_merchant,
    }


def build_feature_vector(raw: Mapping[str, Any]) -> np.ndarray:
    """Return a shape (1, n_features) float32 numpy array in canonical FEATURE_NAMES order."""
    normalized = build_feature_dict(raw)
    values = [normalized[name] for name in FEATURE_NAMES]
    return np.asarray([values], dtype=np.float32)


def batch_feature_matrix(rows: Sequence[Mapping[str, Any]]) -> np.ndarray:
    """Convert a sequence of raw feature mappings into shape (N, n_features) float32."""
    return np.vstack([build_feature_vector(row) for row in rows]).astype(np.float32)


@dataclass(frozen=True)
class RiskTierDecision:
    tier: str
    action: str
    cooldown_seconds: int
    message: str


def classify_risk_tier(score: float, *, force_high: bool = False) -> RiskTierDecision:
    """Map risk score [0, 1] to the ecosystem's graduated behavioral friction tier."""
    if force_high or score > HIGH_RISK_THRESHOLD:
        return RiskTierDecision(
            tier="HIGH",
            action="ESCROW_HOLD_4H",
            cooldown_seconds=4 * 3600,
            message=(
                "Payment blocked under simulated 4-hour cooling escrow. "
                "Report to Forum & generate a 1930 / Bank Nodal Lien dossier."
            ),
        )
    if score >= LOW_RISK_THRESHOLD:
        return RiskTierDecision(
            tier="MEDIUM",
            action="COOLING_PAUSE_30S",
            cooldown_seconds=30,
            message=(
                "Are you on a phone call with someone instructing you to scan this QR "
                "or claim a refund? Please wait 30 seconds before proceeding."
            ),
        )
    return RiskTierDecision(
        tier="LOW",
        action="ALLOW_HANDOFF",
        cooldown_seconds=0,
        message="No strong fraud indicators detected. Safe to hand off to your UPI app.",
    )
