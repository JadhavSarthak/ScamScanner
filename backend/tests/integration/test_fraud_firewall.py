"""Tests for Phase 2E: Integrated Deterministic Fraud Firewall."""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.schemas.fraud_firewall import (
    FirewallDecision,
    FirewallRiskLevel,
    FraudFirewallRequest,
)
from app.services.fraud.fraud_firewall import evaluate_fraud_firewall
from app.services.infrastructure.redis_service import RedisIntelligenceService


def _offline_redis() -> RedisIntelligenceService:
    return RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )


def test_legitimate_looking_payment_allow(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "transaction_id": "TXN_LEGIT_1",
            "upi_uri": "upi://pay?pa=rahul.sharma@okicici&pn=Rahul%20Sharma&am=450&cu=INR",
            "amount": 450,
            "intent_source": "camera_qr",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "LOW"
    assert data["firewall_decision"] == "ALLOW"
    assert data["risk_score"] < 0.25


def test_malformed_upi_uri_blocked(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={"upi_uri": "https://evil.example.com/pay?pa=scam@ybl"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["firewall_decision"] == "BLOCK"
    assert "MALFORMED_UPI_URI" in data["triggered_rules"]


def test_invalid_vpa_blocked(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={"upi_uri": "upi://pay?pa=invalid-vpa&am=500&cu=INR"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["firewall_decision"] == "BLOCK"
    assert "INVALID_VPA" in data["triggered_rules"]


def test_unicode_impersonation_detected(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={"upi_uri": "upi://pay?pa=amaz\u043en@ybl&am=1500&cu=INR"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] in ("HIGH", "CRITICAL")
    assert data["firewall_decision"] in ("WARN", "BLOCK")
    assert "UNICODE_LOOKALIKE_DETECTED" in data["triggered_rules"]
    assert "MIXED_SCRIPT_IDENTIFIER" in data["triggered_rules"]


def test_brand_impersonation_detected(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={"upi_uri": "upi://pay?pa=hdfc-refund-desk@okaxis&am=2000&cu=INR"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "HIGH_BRAND_SIMILARITY_IMPERSONATION" in data["triggered_rules"]
    assert data["firewall_decision"] in ("WARN", "BLOCK")
    assert data["risk_score"] >= 0.25


def test_confirmed_blacklist_match_blocks_critical(db_session: Session) -> None:
    redis_svc = _offline_redis()
    redis_svc.blacklist_vpa("scammer99@ybl", reason="confirmed_fraud")

    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=scammer99@ybl&am=100&cu=INR",
        intent_source="camera_qr",
    )
    res = evaluate_fraud_firewall(req, db_session, redis_svc)
    assert res.risk_level == FirewallRiskLevel.CRITICAL
    assert res.firewall_decision == FirewallDecision.BLOCK
    assert res.risk_score >= 0.95
    assert "CONFIRMED_BLACKLIST_MATCH" in res.triggered_rules


def test_unknown_vpa_not_marked_fraudulent(db_session: Session) -> None:
    redis_svc = _offline_redis()
    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=freshuser2026@oksbi&am=300&cu=INR",
        intent_source="camera_qr",
    )
    res = evaluate_fraud_firewall(req, db_session, redis_svc)
    assert res.risk_level == FirewallRiskLevel.LOW
    assert res.firewall_decision == FirewallDecision.ALLOW
    assert "UNKNOWN_VPA" in res.triggered_rules
    assert res.risk_score == 0.0


def test_redis_and_supabase_unavailable_graceful(db_session: Session) -> None:
    redis_svc = _offline_redis()
    broken_db = MagicMock()
    broken_db.query.side_effect = RuntimeError("Supabase outage")

    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=anyone@okaxis&am=500&cu=INR",
        intent_source="camera_qr",
    )
    res = evaluate_fraud_firewall(req, broken_db, redis_svc)
    assert "REDIS_UNAVAILABLE_FALLBACK" in res.risk_indicators
    assert "SUPABASE_UNAVAILABLE_DEGRADED" in res.risk_indicators
    assert res.firewall_decision == FirewallDecision.ALLOW


def test_multiple_simultaneous_risk_indicators_critical(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "upi_uri": "upi://collect?pa=amaz\u043en-refund@ybl&am=5000&cu=INR",
            "intent_source": "whatsapp",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "CRITICAL"
    assert data["firewall_decision"] == "BLOCK"
    assert data["risk_score"] >= 0.80
    assert len(data["triggered_rules"]) >= 4


def test_risk_scoring_consistency(db_session: Session) -> None:
    redis_svc = _offline_redis()
    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=sbi-kyc-update@ybl&am=1000&cu=INR",
        intent_source="sms",
    )
    r1 = evaluate_fraud_firewall(req, db_session, redis_svc)
    r2 = evaluate_fraud_firewall(req, db_session, redis_svc)
    assert r1.risk_score == r2.risk_score
    assert r1.risk_level == r2.risk_level
    assert r1.firewall_decision == r2.firewall_decision
    assert r1.triggered_rules == r2.triggered_rules
