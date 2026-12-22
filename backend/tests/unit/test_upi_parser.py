"""Unit and API tests for the dedicated UPI URI Parser module."""

from fastapi.testclient import TestClient

from app.schemas.upi_parser import UpiIntentType
from app.services.vpa.upi_parser import parse_upi_uri_strict


def test_valid_upi_payment_uri() -> None:
    uri = (
        "upi://pay?pa=Merchant.Shop@okaxis&pn=Merchant%20Shop"
        "&am=1500.50&cu=INR&tr=REF12345&tn=Order%20Payment&mc=5411"
    )
    res = parse_upi_uri_strict(uri)
    assert res.is_valid is True
    assert res.intent_type == UpiIntentType.PAY
    assert res.fields.pa == "merchant.shop@okaxis"
    assert res.fields.raw_pa == "Merchant.Shop@okaxis"
    assert res.fields.pn == "Merchant Shop"
    assert res.fields.am == 1500.50
    assert res.fields.cu == "INR"
    assert res.fields.tr == "REF12345"
    assert res.fields.tn == "Order Payment"
    assert res.fields.mc == "5411"
    assert res.vpa_syntactically_valid is True
    assert res.ownership_verified is False
    assert res.pn_trusted is False
    assert res.signature_verified is False
    assert res.classification_status == "unknown"
    assert res.original_uri == uri


def test_missing_vpa() -> None:
    res = parse_upi_uri_strict("upi://pay?pn=Someone&am=500&cu=INR")
    assert res.is_valid is False
    assert res.vpa_syntactically_valid is False
    assert res.fields.pa is None
    assert "MISSING_PAYEE_VPA" in res.warnings


def test_invalid_vpa() -> None:
    res = parse_upi_uri_strict("upi://pay?pa=invalid-vpa-format&am=500&cu=INR")
    assert res.is_valid is False
    assert res.vpa_syntactically_valid is False
    assert "INVALID_VPA_FORMAT" in res.warnings


def test_invalid_amount() -> None:
    res_neg = parse_upi_uri_strict("upi://pay?pa=shop@ybl&am=-100&cu=INR")
    assert res_neg.is_valid is False
    assert any(w.startswith("INVALID_AMOUNT") for w in res_neg.warnings)

    res_nan = parse_upi_uri_strict("upi://pay?pa=shop@ybl&am=abc&cu=INR")
    assert res_nan.is_valid is False
    assert any(w.startswith("INVALID_AMOUNT") for w in res_nan.warnings)


def test_missing_currency() -> None:
    res = parse_upi_uri_strict("upi://pay?pa=shop@ybl&am=250")
    assert res.is_valid is True
    assert res.fields.cu is None
    assert "MISSING_CURRENCY" in res.warnings


def test_url_encoded_payee_name_and_note() -> None:
    res = parse_upi_uri_strict(
        "upi://pay?pa=cafe@okicici&pn=Chai%20%26%20Snacks+Co&tn=Bill%20%2342&cu=INR"
    )
    assert res.is_valid is True
    assert res.fields.pn == "Chai & Snacks Co"
    assert res.fields.tn == "Bill #42"
    assert res.pn_trusted is False


def test_duplicate_query_parameters() -> None:
    res = parse_upi_uri_strict(
        "upi://pay?pa=first@ybl&pa=second@okaxis&am=100&am=9999&cu=INR"
    )
    assert "pa" in res.duplicate_parameters
    assert "am" in res.duplicate_parameters
    assert "DUPLICATE_PARAMETER:pa" in res.warnings
    assert "DUPLICATE_PARAMETER:am" in res.warnings


def test_malformed_uri() -> None:
    res = parse_upi_uri_strict("https://phishing.example.com/pay?pa=test@ybl")
    assert res.is_valid is False
    assert res.intent_type == UpiIntentType.UNKNOWN
    assert any(w.startswith("MALFORMED_UPI_URI") for w in res.warnings)


def test_pay_collect_mandate_identification_and_endpoint(client: TestClient) -> None:
    for uri, expected_intent in (
        ("upi://pay?pa=shop@ybl&cu=INR", "PAY"),
        ("upi://collect?pa=req@okaxis&am=500&cu=INR", "COLLECT"),
        ("upi://mandate?pa=sub@okicici&am=199&cu=INR", "MANDATE"),
    ):
        resp = client.post("/api/v1/parse-upi", json={"upi_uri": uri})
        assert resp.status_code == 200
        body = resp.json()
        assert body["intent_type"] == expected_intent
        assert body["is_valid"] is True
        assert body["ownership_verified"] is False
        assert body["pn_trusted"] is False
        assert body["signature_verified"] is False
