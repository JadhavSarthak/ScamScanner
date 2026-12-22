"""Deterministic UPI Fraud Firewall: URI parsing, pn sanitization, homoglyph & brand checks, Redis reputation & intent rules."""

import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from rapidfuzz import fuzz

from app.core.config import get_settings
from app.schemas.analyze import FirewallResult

if TYPE_CHECKING:
    from app.services.infrastructure.redis_service import RedisIntelligenceService

# Common Cyrillic/Greek/Symbol lookalikes mapped to ASCII equivalents
_HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "А": "A",
    "е": "e", "Е": "E",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "х": "x", "Х": "X",
    "і": "i", "І": "I",
    "у": "y", "У": "Y",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "т": "t", "Т": "T",
    "ν": "v", "ο": "o", "α": "a", "ε": "e",
})

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
})

_UNTRUSTED_INTENT_SOURCES = (
    "whatsapp",
    "sms",
    "messaging",
    "telegram",
    "chrome_dom",
    "browser",
    "email",
    "unverified",
)

_DECEPTIVE_PN_LURE_WORDS = (
    "refund",
    "kyc",
    "helpline",
    "support",
    "cashback",
    "prize",
    "lottery",
    "police",
    "cbi",
    "customs",
    "trai",
    "electricity",
    "disconnection",
    "verify",
    "official",
)

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")


@lru_cache
def load_brand_database() -> List[Dict[str, Any]]:
    """Load curated Indian brand/bank/utility dataset."""
    data_path = Path(__file__).resolve().parents[2] / "data" / "brand_database.json"
    with data_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return payload.get("brands", [])


def normalize_homoglyphs(text: str) -> Tuple[str, bool]:
    """Normalize Unicode NFKC and map lookalike characters to ASCII.

    Returns (normalized_lowercase_text, homoglyph_detected).
    """
    nfkc = unicodedata.normalize("NFKC", text)
    mapped = nfkc.translate(_HOMOGLYPH_MAP)
    has_non_ascii_lookalike = mapped != nfkc or any(ord(ch) > 127 for ch in text)
    return mapped.lower(), has_non_ascii_lookalike


def parse_upi_uri(
    upi_uri: Optional[str], fallback_vpa: Optional[str] = None
) -> Tuple[
    str,
    str,
    Optional[str],
    Optional[float],
    Optional[str],
    Optional[str],
    Optional[str],
]:
    """Parse a upi:// URI into (pa, intent_type, pn, am, cu, mc, tr)."""
    if not upi_uri:
        vpa = (fallback_vpa or "").strip().lower()
        return vpa, "pay", None, None, None, None, None

    parsed = urlparse(upi_uri.strip())
    intent_type = (parsed.netloc or parsed.path or "pay").strip("/").lower()
    if intent_type not in ("pay", "collect", "mandate"):
        intent_type = "pay"

    params = parse_qs(parsed.query, keep_blank_values=False)
    vpa = (params.get("pa", [fallback_vpa or ""])[0]).strip().lower()
    pn = params.get("pn", [None])[0]
    cu = params.get("cu", [None])[0]
    mc = params.get("mc", [None])[0]
    tr = params.get("tr", [None])[0]

    amount: Optional[float] = None
    raw_am = params.get("am", [None])[0]
    if raw_am is not None:
        try:
            amount = float(raw_am)
        except ValueError:
            amount = None

    return (
        vpa,
        intent_type,
        pn,
        amount,
        cu.strip().upper() if cu else None,
        mc.strip() if mc else None,
        tr.strip() if tr else None,
    )


def _is_untrusted_source(intent_source: str) -> bool:
    source_lower = intent_source.lower()
    return any(token in source_lower for token in _UNTRUSTED_INTENT_SOURCES)


def _match_brand(compact_text: str, handle: str) -> Tuple[Optional[str], float, bool]:
    """Find closest brand match and whether VPA handle is an official handle."""
    matched_brand: Optional[str] = None
    best_similarity = 0.0
    official_match = False

    if not compact_text:
        return None, 0.0, False

    for brand in load_brand_database():
        brand_name = brand["name"]
        sim_ratio = max(
            fuzz.ratio(compact_text, brand_name),
            fuzz.partial_ratio(compact_text, brand_name) if len(compact_text) >= 4 else 0.0,
        )
        if sim_ratio > best_similarity:
            best_similarity = float(sim_ratio)
            matched_brand = brand_name
            official_match = (
                compact_text == brand_name
                and handle in brand.get("official_handles", [])
            )

    return matched_brand, best_similarity, official_match


def _check_deceptive_pn(
    original_pn: Optional[str],
    vpa_local_compact: str,
    vpa_handle: str,
    similarity_threshold: float,
) -> bool:
    """Detect potentially deceptive payee display names (pn)."""
    if not original_pn:
        return False

    norm_pn, pn_homoglyph = normalize_homoglyphs(original_pn)
    compact_pn = _NON_ALNUM_RE.sub("", norm_pn.translate(_LEET_MAP))

    if pn_homoglyph:
        return True

    if any(word in norm_pn for word in _DECEPTIVE_PN_LURE_WORDS):
        return True

    pn_brand, pn_sim, _ = _match_brand(compact_pn, vpa_handle)
    if pn_brand and pn_sim >= similarity_threshold:
        vpa_brand, _, vpa_official = _match_brand(vpa_local_compact, vpa_handle)
        if not (vpa_official and vpa_brand == pn_brand):
            return True

    return False


def run_firewall(
    upi_uri: Optional[str] = None,
    vpa: Optional[str] = None,
    intent_source: str = "unknown",
    redis_service: Optional["RedisIntelligenceService"] = None,
) -> Tuple[FirewallResult, Optional[float]]:
    """Execute deterministic firewall checks in <1ms.

    Never trusts pn, mc, or signature parameters as proof of merchant authenticity.
    Uncertain verification is always treated as 'unknown'.
    """
    settings = get_settings()
    parsed_vpa, intent_type, original_pn, parsed_amount, cu, mcc, tr = parse_upi_uri(
        upi_uri=upi_uri, fallback_vpa=vpa
    )

    flags: List[str] = []
    blocked = False

    # 1. Strip untrusted Payee Name (pn) - never trust pn for merchant identity
    pn_stripped = original_pn is not None
    sanitized_pn = None
    if pn_stripped:
        flags.append("PN_STRIPPED")

    # 2. Homoglyph & leetspeak normalization on VPA local-part
    local_part, handle = (parsed_vpa.split("@", 1) + [""])[:2]
    norm_local, unicode_homoglyph = normalize_homoglyphs(local_part)
    leet_local = norm_local.translate(_LEET_MAP)
    compact_local = _NON_ALNUM_RE.sub("", leet_local)

    homoglyph_detected = unicode_homoglyph or (leet_local != norm_local)
    if homoglyph_detected:
        flags.append("HOMOGLYPH_DETECTED")

    # 3. Brand collision check against curated Indian brands/utilities
    matched_brand, best_similarity, official_match = _match_brand(compact_local, handle)
    if (
        matched_brand
        and best_similarity >= settings.BRAND_SIMILARITY_THRESHOLD
        and not official_match
    ):
        flags.append(f"BRAND_IMPERSONATION:{matched_brand}")

    # 4. Deceptive Payee Name (pn) detection
    deceptive_pn = _check_deceptive_pn(
        original_pn=original_pn,
        vpa_local_compact=compact_local,
        vpa_handle=handle,
        similarity_threshold=settings.BRAND_SIMILARITY_THRESHOLD,
    )
    if deceptive_pn:
        flags.append("DECEPTIVE_PAYEE_NAME")

    # 5. MCC inspection (do NOT treat MCC or signature as proof of authenticity)
    merchant_verification_status = "unknown"
    if mcc is not None:
        if not (len(mcc) == 4 and mcc.isdigit()):
            flags.append("INVALID_MCC")
        else:
            flags.append("MCC_PRESENT_UNVERIFIED")

    # 6. Currency sanity check
    if cu is not None and cu != "INR":
        flags.append(f"NON_INR_CURRENCY:{cu}")

    # 7. Suspicious payment types & Intent-Context Binding
    if intent_type in ("collect", "mandate"):
        flags.append(f"SUSPICIOUS_PAYMENT_TYPE:{intent_type.upper()}")
        if _is_untrusted_source(intent_source):
            flags.append(f"UNTRUSTED_{intent_type.upper()}_INTENT")
            blocked = True

    # 8. Redis VPA Reputation lookup
    reputation_status = "unknown"
    if redis_service is not None and parsed_vpa:
        if redis_service.is_vpa_blacklisted(parsed_vpa):
            reputation_status = "blacklisted"
            flags.append("BLACKLISTED_VPA")
            blocked = True
        elif redis_service.is_vpa_frozen(parsed_vpa):
            reputation_status = "frozen"
            flags.append("FROZEN_MULE_VPA")
            blocked = True
        else:
            rep = redis_service.get_reputation_indicator(parsed_vpa)
            if rep and rep.get("status"):
                reputation_status = str(rep["status"])
                if reputation_status in ("suspicious", "temporary_warning"):
                    flags.append("SUSPICIOUS_REPUTATION")

    result = FirewallResult(
        parsed_vpa=parsed_vpa,
        intent_type=intent_type,
        original_pn=original_pn,
        sanitized_pn=sanitized_pn,
        pn_stripped=pn_stripped,
        deceptive_pn=deceptive_pn,
        currency=cu,
        transaction_ref=tr,
        mcc=mcc,
        merchant_verification_status=merchant_verification_status,
        homoglyph_detected=homoglyph_detected,
        matched_brand=matched_brand if best_similarity >= settings.BRAND_SIMILARITY_THRESHOLD else None,
        brand_similarity=round(best_similarity, 2),
        reputation_status=reputation_status,
        blocked_by_firewall=blocked,
        flags=flags,
    )
    return result, parsed_amount
