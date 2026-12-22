"""Unit tests for deterministic UPI Fraud Firewall."""

from app.services.fraud.firewall import run_firewall


def test_pn_stripping_and_clean_official_merchant() -> None:
    result, amount = run_firewall(
        upi_uri="upi://pay?pa=paytm@paytm&pn=Paytm%20Official&am=499.00&cu=INR&mc=5411&tr=TXN12345&sign=abc123",
        intent_source="camera_qr",
    )
    assert result.parsed_vpa == "paytm@paytm"
    assert result.pn_stripped is True
    assert result.sanitized_pn is None
    assert result.original_pn == "Paytm Official"
    assert result.currency == "INR"
    assert result.transaction_ref == "TXN12345"
    assert result.merchant_verification_status == "unknown"
    assert amount == 499.0
    assert result.blocked_by_firewall is False
    assert "PN_STRIPPED" in result.flags
    assert not any(f.startswith("BRAND_IMPERSONATION") for f in result.flags)


def test_leetspeak_brand_impersonation_detected() -> None:
    result, _ = run_firewall(
        upi_uri="upi://pay?pa=besc0m@okaxis&pn=BESCOM%20Bill&am=1850",
        intent_source="chrome_dom",
    )
    assert result.homoglyph_detected is True
    assert result.matched_brand == "bescom"
    assert "HOMOGLYPH_DETECTED" in result.flags
    assert "BRAND_IMPERSONATION:bescom" in result.flags


def test_unicode_cyrillic_homoglyph_detected() -> None:
    # Cyrillic 'о' in 'amazоn'
    result, _ = run_firewall(
        vpa="amaz\u043enrefund@ybl",
        intent_source="whatsapp",
    )
    assert result.homoglyph_detected is True
    assert "HOMOGLYPH_DETECTED" in result.flags
    assert any(f.startswith("BRAND_IMPERSONATION:amazon") for f in result.flags)


def test_untrusted_collect_intent_blocked() -> None:
    result, _ = run_firewall(
        upi_uri="upi://collect?pa=fraudster@oksbi&am=9999",
        intent_source="com.whatsapp",
    )
    assert result.intent_type == "collect"
    assert result.blocked_by_firewall is True
    assert "UNTRUSTED_COLLECT_INTENT" in result.flags


def test_untrusted_mandate_intent_blocked() -> None:
    result, _ = run_firewall(
        upi_uri="upi://mandate?pa=rogue@ybl&am=15000",
        intent_source="chrome_dom",
    )
    assert result.intent_type == "mandate"
    assert result.blocked_by_firewall is True
    assert "UNTRUSTED_MANDATE_INTENT" in result.flags


def test_mcc_never_marks_merchant_verified() -> None:
    result, _ = run_firewall(
        upi_uri="upi://pay?pa=shop123@okicici&mc=5411&am=250&sign=fake_sig",
        intent_source="camera_qr",
    )
    assert result.merchant_verification_status == "unknown"
    assert "MCC_PRESENT_UNVERIFIED" in result.flags


def test_deceptive_payee_name_detected() -> None:
    result, _ = run_firewall(
        upi_uri="upi://pay?pa=rahul9988@okaxis&pn=Amazon%20Refund%20Support&am=1500",
        intent_source="whatsapp",
    )
    assert result.deceptive_pn is True
    assert "DECEPTIVE_PAYEE_NAME" in result.flags
