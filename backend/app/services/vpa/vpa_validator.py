"""Dedicated VPA validation and Unicode security service."""

import re
import unicodedata
from typing import List, Set

from app.core.logging import get_logger
from app.schemas.vpa_validator import SuspiciousCharDetail, VpaValidationResult

logger = get_logger(__name__)

_LOCAL_PART_RE = re.compile(r"^[a-z0-9._-]{2,64}$")
_HANDLE_PART_RE = re.compile(r"^[a-z0-9]{2,32}$")
_EMBEDDED_LEET_RE = re.compile(r"(?<=[a-z])[013457](?=[a-z])")

_CYRILLIC_LOOKALIKES = {
    "а": "a", "А": "A", "е": "e", "Е": "E", "о": "o", "О": "O",
    "р": "p", "Р": "P", "с": "c", "С": "C", "х": "x", "Х": "X",
    "і": "i", "І": "I", "у": "y", "У": "Y", "к": "k", "К": "K",
    "м": "m", "М": "M", "т": "t", "Т": "T", "в": "b", "В": "B",
    "н": "h", "Н": "H",
}

_GREEK_LOOKALIKES = {
    "α": "a", "Α": "A", "ε": "e", "Ε": "E", "ο": "o", "Ο": "O",
    "ρ": "p", "Ρ": "P", "ν": "v", "Ν": "N", "ι": "i", "Ι": "I",
    "κ": "k", "Κ": "K", "τ": "t", "Τ": "T", "χ": "x", "Χ": "X",
    "μ": "m", "Μ": "M", "υ": "u", "Υ": "Y",
}


def _detect_script(ch: str) -> str:
    if ch.isascii():
        if ch.isalpha():
            return "LATIN"
        if ch.isdigit():
            return "DIGIT"
        return "COMMON"
    name = unicodedata.name(ch, "")
    for script in ("CYRILLIC", "GREEK", "LATIN", "DEVANAGARI", "ARABIC", "HEBREW"):
        if script in name:
            return script
    return "OTHER"


def validate_vpa_security(vpa: str) -> VpaValidationResult:
    """Validate VPA syntax and inspect Unicode security without altering destination."""
    original_vpa = vpa
    warnings: List[str] = []
    unicode_indicators: List[str] = []
    suspicious_chars: List[SuspiciousCharDetail] = []
    alpha_scripts: Set[str] = set()

    trimmed = original_vpa.strip()
    if trimmed != original_vpa:
        warnings.append("SURROUNDING_WHITESPACE_TRIMMED")

    nfkc = unicodedata.normalize("NFKC", trimmed)
    if nfkc != trimmed:
        unicode_indicators.append("UNICODE_NORMALIZATION_INCONSISTENCY")
        warnings.append("UNICODE_NORMALIZATION_INCONSISTENCY")

    # Inspect characters for invisible, control, lookalike, and mixed-script risks
    invisible_stripped_chars: List[str] = []
    has_cyrillic = False
    has_greek = False
    has_invisible = False

    for idx, ch in enumerate(nfkc):
        cat = unicodedata.category(ch)
        script = _detect_script(ch)
        if script not in ("DIGIT", "COMMON"):
            alpha_scripts.add(script)

        if cat in ("Cf", "Cc"):
            has_invisible = True
            suspicious_chars.append(
                SuspiciousCharDetail(
                    index=idx,
                    char=repr(ch),
                    codepoint=f"U+{ord(ch):04X}",
                    unicode_name=unicodedata.name(ch, "UNKNOWN"),
                    category=cat,
                    script=script,
                    reason="Zero-width or invisible formatting character",
                )
            )
            continue

        invisible_stripped_chars.append(ch)

        if ch in _CYRILLIC_LOOKALIKES or script == "CYRILLIC":
            has_cyrillic = True
            suspicious_chars.append(
                SuspiciousCharDetail(
                    index=idx,
                    char=ch,
                    codepoint=f"U+{ord(ch):04X}",
                    unicode_name=unicodedata.name(ch, "UNKNOWN"),
                    category=cat,
                    script=script,
                    reason="Cyrillic character / Latin lookalike",
                )
            )
        elif ch in _GREEK_LOOKALIKES or script == "GREEK":
            has_greek = True
            suspicious_chars.append(
                SuspiciousCharDetail(
                    index=idx,
                    char=ch,
                    codepoint=f"U+{ord(ch):04X}",
                    unicode_name=unicodedata.name(ch, "UNKNOWN"),
                    category=cat,
                    script=script,
                    reason="Greek character / Latin lookalike",
                )
            )
        elif ord(ch) > 127:
            suspicious_chars.append(
                SuspiciousCharDetail(
                    index=idx,
                    char=ch,
                    codepoint=f"U+{ord(ch):04X}",
                    unicode_name=unicodedata.name(ch, "UNKNOWN"),
                    category=cat,
                    script=script,
                    reason="Non-ASCII character in VPA",
                )
            )

    if has_invisible:
        unicode_indicators.append("ZERO_WIDTH_OR_INVISIBLE_CHARS")
        warnings.append("ZERO_WIDTH_OR_INVISIBLE_CHARS")
    if has_cyrillic:
        unicode_indicators.append("CYRILLIC_LOOKALIKE_DETECTED")
        warnings.append("CYRILLIC_LOOKALIKE_DETECTED")
    if has_greek:
        unicode_indicators.append("GREEK_LOOKALIKE_DETECTED")
        warnings.append("GREEK_LOOKALIKE_DETECTED")

    mixed_script_detected = len(alpha_scripts) > 1
    if mixed_script_detected:
        unicode_indicators.append("MIXED_SCRIPT_DETECTED")
        warnings.append("MIXED_SCRIPT_DETECTED")

    # Build comparison VPA (lowercase, NFKC, invisible chars removed) without mutating original
    comparison_vpa = "".join(invisible_stripped_chars).lower()
    if trimmed and comparison_vpa != trimmed and not unicode_indicators:
        warnings.append("CASE_NORMALIZED_FOR_COMPARISON")

    # Check embedded digit-for-letter substitutions (e.g. besc0m, payt3m) while avoiding
    # false positives on normal trailing digits (e.g. shop123@ybl).
    local_for_leet = comparison_vpa.split("@", 1)[0]
    if _EMBEDDED_LEET_RE.search(local_for_leet):
        unicode_indicators.append("EMBEDDED_DIGIT_LETTER_SUBSTITUTION")
        warnings.append("EMBEDDED_DIGIT_LETTER_SUBSTITUTION")

    # Structural VPA syntax validation on the trimmed raw string (strict ASCII)
    at_count = trimmed.count("@")
    syntactically_valid = False
    if at_count == 0:
        warnings.append("MISSING_AT_SEPARATOR")
    elif at_count > 1:
        warnings.append("MULTIPLE_AT_SEPARATORS")
    else:
        local_part, handle_part = trimmed.lower().split("@", 1)
        if not local_part or not handle_part:
            warnings.append("EMPTY_VPA_SEGMENT")
        elif not (_LOCAL_PART_RE.match(local_part) and _HANDLE_PART_RE.match(handle_part)):
            warnings.append("INVALID_VPA_CHARACTERS_OR_LENGTH")
        else:
            syntactically_valid = True

    if not syntactically_valid:
        status = "INVALID"
    elif unicode_indicators:
        status = "SUSPICIOUS_UNICODE"
    elif warnings:
        status = "VALID_WITH_WARNINGS"
    else:
        status = "VALID"

    logger.info(
        "Validated VPA: valid=%s status=%s unicode_flags=%d",
        syntactically_valid,
        status,
        len(unicode_indicators),
    )

    return VpaValidationResult(
        original_vpa=original_vpa,
        normalized_comparison_vpa=comparison_vpa,
        syntactically_valid=syntactically_valid,
        ownership_verified=False,
        unicode_risk_indicators=unicode_indicators,
        mixed_script_detected=mixed_script_detected,
        detected_scripts=sorted(alpha_scripts),
        suspicious_characters=suspicious_chars,
        warnings=warnings,
        validation_status=status,
    )
