"""Tests for Phase 10: ONNX LightGBM Integration into Integrated Fraud Firewall."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.schemas.fraud_firewall import (
    FirewallDecision,
    FirewallRiskLevel,
    FraudFirewallRequest,
)
from app.services.fraud.fraud_firewall import evaluate_fraud_firewall
from app.services.ml.ml_service import OnnxMLService
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.ml.shap_service import get_shap_worker


def test_analyze_with_all_12_features_runs_onnx_and_async_shap(
    client: TestClient,
) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "transaction_id": "TXN_P10_ML_1",
            "upi_uri": "upi://collect?pa=besc0m-refund@ybl&pn=BESCOM&am=4500&cu=INR",
            "amount": 4500.0,
            "intent_source": "whatsapp",
            "is_new_vpa": True,
            "sim_changed_24h": True,
            "is_new_device": True,
            "is_odd_hour": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["transaction_id"] == "TXN_P10_ML_1"
    assert data["ml_prediction"]["status"] == "SCORED"
    assert data["ml_prediction"]["model_available"] is True
    assert data["ml_prediction"]["model_version"] == "upi_fraud_lightgbm_onnx"
    assert data["ml_prediction"]["fraud_probability"] is not None
    assert data["ml_prediction"]["predicted_class"] in (0, 1)
    assert data["ml_prediction"]["inference_ms"] is not None
    assert data["explanation_status"] == "PENDING"
    assert data["risk_level"] == "CRITICAL"
    assert data["firewall_decision"] == "BLOCK"

    # Wait for async SHAP worker to complete
    get_shap_worker().wait_until_empty(timeout=3.0)
    shap_resp = client.get("/api/v1/intelligence/shap/TXN_P10_ML_1")
    assert shap_resp.status_code == 200
    assert len(shap_resp.json()["top_features"]) <= 3


def test_missing_telemetry_never_fabricated(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "upi_uri": "upi://pay?pa=rahul.sharma@okicici&am=500&cu=INR",
            "intent_source": "camera_qr",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ml_prediction"]["status"] == "SKIPPED_MISSING_FEATURES"
    assert data["ml_prediction"]["fraud_probability"] is None
    assert set(data["ml_prediction"]["missing_features"]) == {
        "is_new_vpa",
        "sim_changed_24h",
        "is_new_device",
    }
    assert data["explanation_status"] == "SKIPPED"
    assert data["firewall_decision"] == "ALLOW"


def test_confirmed_blacklist_cannot_be_overridden_by_low_ml_score(
    db_session: Session,
) -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    offline_redis.blacklist_vpa("blacklisted@ybl", reason="confirmed_scam")

    ml_svc = OnnxMLService()
    # Force ML predict to return an ultra-low 0.01 probability
    ml_svc.predict = lambda _f: (0.01, 0, 0.1, True)  # type: ignore[method-assign]

    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=blacklisted@ybl&am=100&cu=INR",
        intent_source="camera_qr",
        is_new_vpa=False,
        sim_changed_24h=False,
        is_new_device=False,
        is_odd_hour=False,
    )
    res = evaluate_fraud_firewall(req, db_session, offline_redis, ml_service=ml_svc)
    assert res.risk_level == FirewallRiskLevel.CRITICAL
    assert res.firewall_decision == FirewallDecision.BLOCK
    assert res.risk_score >= 0.95
    assert "CONFIRMED_BLACKLIST_MATCH" in res.triggered_rules


def test_missing_onnx_model_graceful_fallback(db_session: Session) -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    missing_ml = OnnxMLService(model_path="ml/models/nonexistent.onnx")

    req = FraudFirewallRequest(
        upi_uri="upi://pay?pa=anyone@okaxis&am=500&cu=INR",
        intent_source="camera_qr",
        is_new_vpa=False,
        sim_changed_24h=False,
        is_new_device=False,
        is_odd_hour=False,
    )
    res = evaluate_fraud_firewall(req, db_session, offline_redis, ml_service=missing_ml)
    assert res.ml_prediction.status == "MODEL_UNAVAILABLE"
    assert res.ml_prediction.model_available is False
    assert "ML_UNAVAILABLE_FALLBACK" in res.risk_indicators
    assert res.firewall_decision == FirewallDecision.ALLOW
