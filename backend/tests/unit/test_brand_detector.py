"""Tests for Phase 2C: Brand Impersonation and Similarity Detection."""

from fastapi.testclient import TestClient

from app.services.vpa.brand_detector import detect_brand_impersonation


def test_exact_brand_match_keeps_identity_unverified() -> None:
    res = detect_brand_impersonation("paytm@okaxis")
    assert res.matched_brand == "Paytm"
    assert res.matched_brand_id == "PAY_PAYTM"
    assert res.brand_category == "payment_app"
    assert res.similarity_score == 100.0
    assert res.matching_method == "exact_alias"
    assert res.merchant_identity_verified is False
    assert res.status == "BRAND_SIMILARITY_DETECTED"


def test_typographical_variation() -> None:
    res = detect_brand_impersonation("flipkrt@ybl")
    assert res.matched_brand == "Flipkart"
    assert res.similarity_score >= 82.0
    assert res.status == "HIGH_SIMILARITY_SUSPICIOUS"
    assert "TYPOSQUATTING_SIMILARITY" in res.risk_indicators


def test_character_substitution_leetspeak() -> None:
    res = detect_brand_impersonation("besc0m@okaxis")
    assert res.matched_brand == "BESCOM"
    assert res.brand_category == "utility"
    assert res.similarity_score == 100.0
    assert "EMBEDDED_DIGIT_LETTER_SUBSTITUTION" in res.unicode_indicators
    assert res.status == "HIGH_SIMILARITY_SUSPICIOUS"


def test_unicode_lookalike_impersonation() -> None:
    # Cyrillic 'о' (\u043e)
    res = detect_brand_impersonation("amaz\u043en@ybl")
    assert res.matched_brand == "Amazon India"
    assert "CYRILLIC_LOOKALIKE_DETECTED" in res.unicode_indicators
    assert res.status == "HIGH_SIMILARITY_SUSPICIOUS"


def test_brand_prefixes_and_suffixes_with_lure_tokens() -> None:
    res = detect_brand_impersonation("sbi-kyc-update@ybl")
    assert res.matched_brand == "State Bank of India"
    assert res.brand_category == "bank"
    assert "kyc" in res.suspicious_tokens
    assert "update" in res.suspicious_tokens
    assert res.status == "HIGH_SIMILARITY_SUSPICIOUS"


def test_unrelated_vpa_no_brand_match() -> None:
    res = detect_brand_impersonation("rahul.verma99@okicici")
    assert res.matched_brand is None
    assert res.status == "NO_BRAND_MATCH"
    assert res.merchant_identity_verified is False


def test_legitimate_brand_like_merchant_name_not_marked_fraud() -> None:
    res = detect_brand_impersonation("paytm.store123@okaxis")
    assert res.matched_brand == "Paytm"
    assert res.suspicious_tokens == []
    assert res.unicode_indicators == []
    assert res.status == "BRAND_SIMILARITY_DETECTED"
    assert res.merchant_identity_verified is False


def test_empty_and_malformed_inputs() -> None:
    for bad in ("", "   ", "not-a-vpa"):
        res = detect_brand_impersonation(bad)
        assert res.status == "INVALID_INPUT"
        assert res.matched_brand is None


def test_false_positive_protection_for_short_brand_names() -> None:
    for safe in ("alice@okaxis", "public.library@ybl", "robin.sharma@oksbi"):
        res = detect_brand_impersonation(safe)
        assert res.status == "NO_BRAND_MATCH"


def test_analyze_brand_endpoint_and_parser_integration(client: TestClient) -> None:
    resp = client.post("/api/v1/analyze-brand", json={"vpa": "hdfc-refund-desk@okaxis"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched_brand"] == "HDFC Bank"
    assert "refund" in body["suspicious_tokens"]
    assert body["merchant_identity_verified"] is False
    assert body["status"] == "HIGH_SIMILARITY_SUSPICIOUS"

    parse_resp = client.post(
        "/api/v1/parse-upi",
        json={"upi_uri": "upi://pay?pa=hdfc-refund-desk@okaxis&am=500&cu=INR"},
    )
    assert parse_resp.status_code == 200
    parsed = parse_resp.json()
    assert parsed["brand_analysis"] is not None
    assert parsed["brand_analysis"]["matched_brand"] == "HDFC Bank"
