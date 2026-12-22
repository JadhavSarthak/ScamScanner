"""Integration tests for Gemini AI + Fraud Firewall + API endpoints."""

import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.schemas.gemini_intelligence import GeminiAnalysisStatus, GeminiRiskAssessment
from app.services.gemini.gemini_service import reset_gemini_metrics
from app.services.infrastructure.redis_service import get_redis_service


@pytest.fixture(autouse=True)
def _configure_gemini_for_integration(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GEMINI_ENABLED", "true")
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_RATE_LIMIT_PER_MIN", "3")
    get_settings.cache_clear()
    reset_gemini_metrics()
    yield
    get_settings.cache_clear()


def test_analyze_endpoint_uses_gemini_for_unknown_vpa(client: TestClient) -> None:
    suspicious_json = json.dumps(
        {
            "risk_assessment": "SUSPICIOUS",
            "risk_score": 0.78,
            "brand_impersonation": False,
            "suspicious_patterns": ["urgency_prize_lure"],
            "explanation": "VPA local part contains lottery/prize lure keywords.",
            "confidence": "MEDIUM",
            "limitations": [],
        }
    )

    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value=suspicious_json):
        resp = client.post(
            "/api/v1/analyze",
            json={
                "transaction_id": "TXN_GEMINI_1",
                "upi_uri": "upi://pay?pa=winner.prize.claim@okaxis&pn=Prize&am=999&cu=INR",
                "amount": 999,
                "intent_source": "camera_qr",
            },
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["gemini_intelligence"] is not None
    assert data["gemini_intelligence"]["analysis_status"] == "COMPLETED"
    assert data["gemini_intelligence"]["risk_assessment"] == "SUSPICIOUS"
    assert data["gemini_intelligence"]["ownership_verified"] is False
    assert "GEMINI_SECONDARY_RISK_INDICATOR" in data["triggered_rules"]
    assert data["firewall_decision"] in ("WARN", "BLOCK")


def test_legitimate_looking_gemini_does_not_auto_approve(client: TestClient) -> None:
    low_risk_json = json.dumps(
        {
            "risk_assessment": "LOW_RISK",
            "risk_score": 0.05,
            "brand_impersonation": False,
            "suspicious_patterns": [],
            "explanation": "No obvious lexical anomalies detected.",
            "confidence": "LOW",
            "limitations": [],
        }
    )

    # COLLECT from untrusted WhatsApp source must still BLOCK regardless of Gemini LOW_RISK
    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value=low_risk_json):
        resp = client.post(
            "/api/v1/analyze",
            json={
                "upi_uri": "upi://collect?pa=rahul.sharma@okicici&am=1500&cu=INR",
                "intent_source": "whatsapp",
            },
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["firewall_decision"] == "BLOCK"
    assert "UNTRUSTED_CONTEXT_COLLECT_OR_MANDATE" in data["triggered_rules"]


def test_confirmed_blacklist_cannot_be_overridden_by_gemini(
    client: TestClient, db_session: Session
) -> None:
    redis_svc = get_redis_service()
    redis_svc.blacklist_vpa("known.scammer@ybl", reason="confirmed_scam")

    with patch("app.services.gemini.gemini_service._call_gemini_sdk") as mock_sdk:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "upi_uri": "upi://pay?pa=known.scammer@ybl&am=500&cu=INR",
                "intent_source": "camera_qr",
            },
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["firewall_decision"] == "BLOCK"
    assert "CONFIRMED_BLACKLIST_MATCH" in data["triggered_rules"]
    # Gemini must not even be called for confirmed blacklist
    assert mock_sdk.call_count == 0


def test_gemini_endpoint_rate_limiting_and_auth(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    low_risk_json = json.dumps(
        {
            "risk_assessment": "LOW_RISK",
            "risk_score": 0.1,
            "brand_impersonation": False,
            "suspicious_patterns": [],
            "explanation": "Benign personal-looking VPA.",
            "confidence": "LOW",
            "limitations": [],
        }
    )

    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value=low_risk_json):
        for idx in range(3):
            ok_resp = client.post(
                "/api/v1/gemini/analyze-vpa",
                json={"vpa": f"rate.user{idx}@ybl"},
            )
            assert ok_resp.status_code == 200
            assert ok_resp.json()["analysis_status"] == GeminiAnalysisStatus.COMPLETED.value

        # 4th request within 60s exceeds GEMINI_RATE_LIMIT_PER_MIN=3
        limited = client.post(
            "/api/v1/gemini/analyze-vpa",
            json={"vpa": "rate.user99@ybl"},
        )
        assert limited.status_code == 429

    # Auth enforcement when REQUIRE_API_KEY=true
    monkeypatch.setenv("REQUIRE_API_KEY", "true")
    monkeypatch.setenv("API_KEY", "super-secret-test-key-12345")
    get_settings.cache_clear()
    unauth = client.post("/api/v1/gemini/analyze-vpa", json={"vpa": "auth.test@ybl"})
    assert unauth.status_code == 401
