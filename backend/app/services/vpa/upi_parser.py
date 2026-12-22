"""Dedicated UPI URI Parser service for extracting and validating UPI payment URIs."""

import math
import re
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.schemas.brand_detector import BrandDetectionResult
from app.schemas.upi_parser import ParsedUpiFields, UpiIntentType, UpiParseResponse
from app.schemas.vpa_validator import VpaValidationResult
from app.services.vpa.brand_detector import detect_brand_impersonation
from app.services.vpa.vpa_validator import validate_vpa_security

logger = get_logger(__name__)

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")
_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_MCC_RE = re.compile(r"^\d{4}$")


def _first_param(params: Dict[str, List[str]], key: str) -> Optional[str]:
    values = params.get(key)
    if not values:
        return None
    val = values[0].strip()
    return val if val else None


def parse_upi_uri_strict(upi_uri: str) -> UpiParseResponse:
    """Parse and validate a UPI URI safely without trusting pn or inventing verification."""
    cleaned_uri = sanitize_text(upi_uri, max_length=4096)
    warnings: List[str] = []
    duplicate_params: List[str] = []

    if not cleaned_uri:
        return UpiParseResponse(
            is_valid=False,
            intent_type=UpiIntentType.UNKNOWN,
            fields=ParsedUpiFields(),
            vpa_syntactically_valid=False,
            warnings=["MALFORMED_UPI_URI: Empty URI provided."],
            original_uri=cleaned_uri,
        )

    parsed = urlparse(cleaned_uri)
    scheme = (parsed.scheme or "").lower()
    if scheme != "upi":
        return UpiParseResponse(
            is_valid=False,
            intent_type=UpiIntentType.UNKNOWN,
            fields=ParsedUpiFields(),
            vpa_syntactically_valid=False,
            warnings=["MALFORMED_UPI_URI: URI scheme must be 'upi://'."],
            original_uri=cleaned_uri,
        )

    # Identify intent type: PAY, COLLECT, MANDATE
    raw_intent = (parsed.netloc or parsed.path or "").strip("/").upper()
    if raw_intent == "PAY":
        intent_type = UpiIntentType.PAY
    elif raw_intent == "COLLECT":
        intent_type = UpiIntentType.COLLECT
    elif raw_intent == "MANDATE":
        intent_type = UpiIntentType.MANDATE
    else:
        intent_type = UpiIntentType.UNKNOWN
        warnings.append(f"UNRECOGNIZED_INTENT_TYPE:{raw_intent or 'EMPTY'}")

    if intent_type in (UpiIntentType.COLLECT, UpiIntentType.MANDATE):
        warnings.append(f"HIGH_CAUTION_INTENT:{intent_type.value}")

    # Parse query parameters while detecting duplicates
    raw_params = parse_qs(parsed.query, keep_blank_values=True)
    params: Dict[str, List[str]] = {}
    for k, vals in raw_params.items():
        k_lower = k.lower()
        if k_lower in params:
            params[k_lower].extend(vals)
        else:
            params[k_lower] = list(vals)

    for k, vals in params.items():
        if len(vals) > 1:
            duplicate_params.append(k)
            warnings.append(f"DUPLICATE_PARAMETER:{k}")

    # Extract pa (Payee VPA) and run advanced VPA & Unicode security validation
    raw_pa = _first_param(params, "pa")
    normalized_pa = raw_pa.lower() if raw_pa else None
    vpa_validation: Optional[VpaValidationResult] = None
    brand_analysis: Optional[BrandDetectionResult] = None
    vpa_valid = False
    if not normalized_pa:
        warnings.append("MISSING_PAYEE_VPA")
    else:
        vpa_validation = validate_vpa_security(raw_pa)  # type: ignore[arg-type]
        brand_analysis = detect_brand_impersonation(raw_pa)  # type: ignore[arg-type]
        vpa_valid = vpa_validation.syntactically_valid
        if not vpa_valid:
            warnings.append("INVALID_VPA_FORMAT")
        for indicator in vpa_validation.unicode_risk_indicators:
            if indicator not in warnings:
                warnings.append(indicator)

    # Extract pn (Payee Display Name) - never trusted as proof of merchant identity
    pn = _first_param(params, "pn")
    if pn is not None:
        warnings.append("UNTRUSTED_PAYEE_DISPLAY_NAME")

    # Extract and validate am (Amount)
    raw_am = _first_param(params, "am")
    amount: Optional[float] = None
    amount_valid = True
    if raw_am is not None:
        try:
            parsed_am = float(raw_am)
            if not math.isfinite(parsed_am) or parsed_am <= 0:
                amount_valid = False
                warnings.append("INVALID_AMOUNT: Amount must be a positive finite number.")
            else:
                amount = parsed_am
        except ValueError:
            amount_valid = False
            warnings.append("INVALID_AMOUNT: Unable to parse numeric amount.")

    # Extract and validate cu (Currency)
    raw_cu = _first_param(params, "cu")
    cu: Optional[str] = None
    currency_valid = True
    if raw_cu is None:
        warnings.append("MISSING_CURRENCY")
    else:
        cu = raw_cu.upper()
        if not _ISO_CURRENCY_RE.match(cu):
            currency_valid = False
            warnings.append(f"INVALID_CURRENCY:{cu}")
        elif cu != "INR":
            warnings.append(f"NON_INR_CURRENCY:{cu}")

    # Extract tr (Transaction Reference), tn (Transaction Note), mc (Merchant Category)
    tr = _first_param(params, "tr")
    tn = _first_param(params, "tn")
    mc = _first_param(params, "mc")
    if mc is not None and not _MCC_RE.match(mc):
        warnings.append(f"INVALID_MCC_FORMAT:{mc}")

    is_valid = (
        intent_type != UpiIntentType.UNKNOWN
        and vpa_valid
        and amount_valid
        and currency_valid
    )

    logger.info(
        "Parsed UPI URI: intent=%s valid=%s warnings=%d",
        intent_type.value,
        is_valid,
        len(warnings),
    )

    return UpiParseResponse(
        is_valid=is_valid,
        intent_type=intent_type,
        fields=ParsedUpiFields(
            pa=normalized_pa,
            raw_pa=raw_pa,
            pn=pn,
            am=amount,
            cu=cu,
            tr=tr,
            tn=tn,
            mc=mc,
        ),
        vpa_syntactically_valid=vpa_valid,
        ownership_verified=False,
        pn_trusted=False,
        signature_verified=False,
        classification_status="unknown",
        duplicate_parameters=sorted(duplicate_params),
        warnings=warnings,
        vpa_validation=vpa_validation,
        brand_analysis=brand_analysis,
        original_uri=cleaned_uri,
    )
