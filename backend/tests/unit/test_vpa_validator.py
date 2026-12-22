"""Tests for Advanced VPA Validation and Unicode Security (Phase 2B)."""

from fastapi.testclient import TestClient

from app.services.vpa.vpa_validator import validate_vpa_security


def test_valid_vpa() -> None:
    res = validate_vpa_security("merchant.shop@okaxis")
    assert res.original_vpa == "merchant.shop@okaxis"
    assert res.normalized_comparison_vpa == "merchant.shop@okaxis"
    assert res.syntactically_valid is True
    assert res.ownership_verified is False
    assert res.mixed_script_detected is False
    assert res.unicode_risk_indicators == []
    assert res.validation_status == "VALID"


def test_invalid_vpa_characters() -> None:
    res = validate_vpa_security("bad$vpa!@okaxis")
    assert res.syntactically_valid is False
    assert res.validation_status == "INVALID"
    assert "INVALID_VPA_CHARACTERS_OR_LENGTH" in res.warnings


def test_missing_at_separator() -> None:
    res = validate_vpa_security("merchantokaxis")
    assert res.syntactically_valid is False
    assert res.validation_status == "INVALID"
    assert "MISSING_AT_SEPARATOR" in res.warnings


def test_multiple_at_separators() -> None:
    res = validate_vpa_security("a@b@okaxis")
    assert res.syntactically_valid is False
    assert res.validation_status == "INVALID"
    assert "MULTIPLE_AT_SEPARATORS" in res.warnings


def test_cyrillic_lookalike_characters() -> None:
    # Cyrillic 'о' (\u043e) in amazоn@ybl
    res = validate_vpa_security("amaz\u043en@ybl")
    assert res.original_vpa == "amaz\u043en@ybl"
    assert res.syntactically_valid is False
    assert "CYRILLIC_LOOKALIKE_DETECTED" in res.unicode_risk_indicators
    assert res.mixed_script_detected is True
    assert any(c.codepoint == "U+043E" for c in res.suspicious_characters)


def test_greek_lookalike_characters() -> None:
    # Greek 'ο' (\u03bf) in gοogle@okicici
    res = validate_vpa_security("g\u03bfogle@okicici")
    assert res.syntactically_valid is False
    assert "GREEK_LOOKALIKE_DETECTED" in res.unicode_risk_indicators
    assert res.mixed_script_detected is True
    assert any(c.codepoint == "U+03BF" for c in res.suspicious_characters)


def test_zero_width_characters() -> None:
    res = validate_vpa_security("pay\u200btm@paytm")
    assert res.original_vpa == "pay\u200btm@paytm"
    assert res.normalized_comparison_vpa == "paytm@paytm"
    assert res.syntactically_valid is False
    assert "ZERO_WIDTH_OR_INVISIBLE_CHARS" in res.unicode_risk_indicators
    assert any(c.codepoint == "U+200B" for c in res.suspicious_characters)


def test_mixed_scripts_and_nfkc_inconsistency() -> None:
    # Fullwidth 'ａ' (\uff41) + Cyrillic 'о' (\u043e)
    res = validate_vpa_security("\uff41maz\u043en@ybl")
    assert "UNICODE_NORMALIZATION_INCONSISTENCY" in res.unicode_risk_indicators
    assert "MIXED_SCRIPT_DETECTED" in res.unicode_risk_indicators
    assert res.mixed_script_detected is True


def test_case_normalization() -> None:
    res = validate_vpa_security("Merchant.Name@OkAxis")
    assert res.original_vpa == "Merchant.Name@OkAxis"
    assert res.normalized_comparison_vpa == "merchant.name@okaxis"
    assert res.syntactically_valid is True
    assert "CASE_NORMALIZED_FOR_COMPARISON" in res.warnings
    assert res.validation_status == "VALID_WITH_WARNINGS"


def test_whitespace_handling() -> None:
    res = validate_vpa_security("  shop@ybl  ")
    assert res.original_vpa == "  shop@ybl  "
    assert res.normalized_comparison_vpa == "shop@ybl"
    assert res.syntactically_valid is True
    assert "SURROUNDING_WHITESPACE_TRIMMED" in res.warnings


def test_legitimate_vpas_resembling_brand_names_no_false_positives() -> None:
    for vpa in ("paytm.store123@okaxis", "amazon.seller01@ybl", "sbi.branch42@oksbi"):
        res = validate_vpa_security(vpa)
        assert res.syntactically_valid is True
        assert res.unicode_risk_indicators == []
        assert res.mixed_script_detected is False
        assert res.validation_status == "VALID"


def test_validate_vpa_endpoint_and_parser_integration(client: TestClient) -> None:
    resp = client.post("/api/v1/validate-vpa", json={"vpa": "besc\u043em@okaxis"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["original_vpa"] == "besc\u043em@okaxis"
    assert body["ownership_verified"] is False
    assert "CYRILLIC_LOOKALIKE_DETECTED" in body["unicode_risk_indicators"]

    parse_resp = client.post(
        "/api/v1/parse-upi",
        json={"upi_uri": "upi://pay?pa=besc\u043em@okaxis&am=500&cu=INR"},
    )
    assert parse_resp.status_code == 200
    parsed = parse_resp.json()
    assert parsed["vpa_validation"] is not None
    assert "CYRILLIC_LOOKALIKE_DETECTED" in parsed["warnings"]
