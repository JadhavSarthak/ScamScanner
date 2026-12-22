"""Brand Impersonation and Similarity Detection service using RapidFuzz and Phase 2B Unicode checks."""

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rapidfuzz import fuzz

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.brand_detector import BrandDetectionResult
from app.services.vpa.vpa_validator import (
    _CYRILLIC_LOOKALIKES,
    _GREEK_LOOKALIKES,
    validate_vpa_security,
)

logger = get_logger(__name__)

_LOOKALIKE_TRANS = str.maketrans({**_CYRILLIC_LOOKALIKES, **_GREEK_LOOKALIKES})
_LEET_TRANS = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
_TOKEN_SPLIT_RE = re.compile(r"[._\-]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")

_IMPERSONATION_LURE_TOKENS = {
    "refund",
    "kyc",
    "support",
    "helpline",
    "official",
    "verify",
    "verification",
    "care",
    "bill",
    "desk",
    "cashback",
    "update",
    "customercare",
    "security",
}


@lru_cache
def load_brand_dataset() -> List[Dict[str, Any]]:
    """Load temporary curated brand dataset (replaceable with bulk Supabase source later)."""
    settings = get_settings()
    path = Path(settings.BRAND_DATASET_PATH)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[3] / settings.BRAND_DATASET_PATH
    with path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return payload.get("brands", [])


def _normalize_for_brand_comparison(local_part: str) -> str:
    """Fold Unicode lookalikes and embedded leetspeak into ASCII for comparison only."""
    folded = local_part.translate(_LOOKALIKE_TRANS).lower()
    # Apply leetspeak folding only when digits are embedded in or adjacent to letters
    if re.search(r"[a-z][013457]|[013457][a-z]", folded):
        folded = folded.translate(_LEET_TRANS)
    return folded


def _score_alias_against_local(
    folded_local: str,
    compact_local: str,
    tokens: List[str],
    alias: str,
) -> Tuple[float, str]:
    """Compare a brand alias against the full local part and its tokens safely."""
    if compact_local == alias:
        return 100.0, "exact_alias"

    if alias in tokens:
        return 96.0, "exact_token"

    # Prefix / suffix match (only for aliases >= 4 chars or token-bounded to avoid false positives)
    best_score = float(fuzz.ratio(compact_local, alias))
    method = "fuzzy_ratio"

    for token in tokens:
        if len(token) < 3:
            continue
        token_ratio = float(fuzz.ratio(token, alias))
        if token_ratio > best_score:
            best_score = token_ratio
            method = "fuzzy_token_ratio"

    if len(alias) >= 4 and (folded_local.startswith(alias) or folded_local.endswith(alias)):
        prefix_score = max(90.0, best_score)
        if prefix_score >= best_score:
            best_score = prefix_score
            method = "prefix_suffix_match"

    return round(best_score, 2), method


def detect_brand_impersonation(vpa: str) -> BrandDetectionResult:
    """Analyze a VPA for brand similarity and impersonation indicators.

    Keeps brand similarity strictly separate from merchant identity verification
    and avoids classifying unknown VPAs as fraudulent from similarity alone.
    """
    settings = get_settings()
    raw_input = vpa or ""
    trimmed = raw_input.strip()

    if not trimmed or "@" not in trimmed:
        return BrandDetectionResult(
            input_vpa=raw_input,
            normalized_identifier=trimmed.lower(),
            matching_method="none",
            merchant_identity_verified=False,
            risk_indicators=["INVALID_OR_EMPTY_VPA"] if trimmed else ["EMPTY_INPUT"],
            explanations=[
                "Input is empty or missing '@' VPA separator; brand comparison skipped."
            ],
            status="INVALID_INPUT",
        )

    # Reuse Phase 2B Unicode & VPA security analysis
    vpa_sec = validate_vpa_security(trimmed)
    unicode_indicators = list(vpa_sec.unicode_risk_indicators)

    local_part = vpa_sec.normalized_comparison_vpa.split("@", 1)[0]
    folded_local = _normalize_for_brand_comparison(local_part)
    compact_local = _NON_ALNUM_RE.sub("", folded_local)
    tokens = [t for t in _TOKEN_SPLIT_RE.split(folded_local) if t]

    suspicious_tokens = sorted(
        {tok for tok in tokens if tok in _IMPERSONATION_LURE_TOKENS}
    )

    best_brand: Optional[Dict[str, Any]] = None
    best_score = 0.0
    best_method = "none"

    for brand in load_brand_dataset():
        for alias in brand.get("recognized_aliases", []):
            alias_norm = alias.strip().lower()
            score, method = _score_alias_against_local(
                folded_local=folded_local,
                compact_local=compact_local,
                tokens=tokens,
                alias=alias_norm,
            )
            if score > best_score:
                best_score = score
                best_brand = brand
                best_method = method

    threshold = settings.BRAND_SIMILARITY_THRESHOLD
    high_threshold = settings.BRAND_HIGH_SIMILARITY_THRESHOLD

    risk_indicators: List[str] = []
    explanations: List[str] = []

    if best_brand is None or best_score < threshold:
        if suspicious_tokens:
            risk_indicators.append("SUSPICIOUS_LURE_TOKENS")
            explanations.append(
                f"Detected lure tokens ({', '.join(suspicious_tokens)}), though no dataset brand matched above {threshold:.0f}%."
            )
        if unicode_indicators:
            risk_indicators.extend(unicode_indicators)
            explanations.append("Unicode security anomalies detected in identifier.")
        if not explanations:
            explanations.append("No significant brand similarity detected against the current dataset.")

        return BrandDetectionResult(
            input_vpa=raw_input,
            normalized_identifier=folded_local,
            similarity_score=round(best_score, 2),
            matching_method="none",
            merchant_identity_verified=False,
            suspicious_tokens=suspicious_tokens,
            unicode_indicators=unicode_indicators,
            risk_indicators=risk_indicators,
            explanations=explanations,
            status="NO_BRAND_MATCH",
        )

    matched_name = str(best_brand["official_brand_name"])
    matched_id = str(best_brand["brand_id"])
    matched_category = str(best_brand["category"])

    risk_indicators.append(f"BRAND_SIMILARITY:{matched_id}")
    if suspicious_tokens:
        risk_indicators.append("SUSPICIOUS_LURE_TOKENS")
    if unicode_indicators:
        risk_indicators.extend(unicode_indicators)

    has_impersonation_signals = bool(suspicious_tokens or unicode_indicators)
    if has_impersonation_signals and best_score >= threshold:
        status = "HIGH_SIMILARITY_SUSPICIOUS"
        explanations.append(
            f"Identifier resembles '{matched_name}' ({best_score:.1f}% via {best_method}) combined with suspicious impersonation signals."
        )
    elif best_score >= high_threshold and best_method in ("fuzzy_ratio", "fuzzy_token_ratio") and compact_local not in best_brand.get("recognized_aliases", []):
        status = "HIGH_SIMILARITY_SUSPICIOUS"
        risk_indicators.append("TYPOSQUATTING_SIMILARITY")
        explanations.append(
            f"Close typographical similarity ({best_score:.1f}%) to '{matched_name}' without exact alias match."
        )
    else:
        status = "BRAND_SIMILARITY_DETECTED"
        explanations.append(
            f"Identifier matches or resembles '{matched_name}' ({best_score:.1f}% via {best_method}). Similarity alone does not prove fraud or merchant ownership."
        )

    logger.info(
        "Brand check: matched=%s score=%.1f status=%s",
        matched_id,
        best_score,
        status,
    )

    return BrandDetectionResult(
        input_vpa=raw_input,
        normalized_identifier=folded_local,
        matched_brand=matched_name,
        matched_brand_id=matched_id,
        similarity_score=round(best_score, 2),
        matching_method=best_method,
        brand_category=matched_category,
        merchant_identity_verified=False,
        suspicious_tokens=suspicious_tokens,
        unicode_indicators=unicode_indicators,
        risk_indicators=risk_indicators,
        explanations=explanations,
        status=status,
    )
