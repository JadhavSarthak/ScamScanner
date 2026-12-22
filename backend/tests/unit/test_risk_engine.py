"""Unit tests for the Risk Decision Engine."""

from app.schemas.analyze import AnalyzeRequest, RiskTier
from app.services.ml.ml_service import OnnxMLService
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.fraud.risk_engine import evaluate_transaction


def _services() -> tuple[RedisIntelligenceService, OnnxMLService]:
    redis_svc = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    ml_svc = OnnxMLService(model_path="models/nonexistent_model.onnx")
    return redis_svc, ml_svc


def test_low_risk_verified_merchant() -> None:
    redis_svc, ml_svc = _services()
    req = AnalyzeRequest(
        transaction_id="TXN_LOW_01",
        upi_uri="upi://pay?pa=paytm@paytm&pn=Paytm&am=250&mc=5411&sign=valid",
        intent_source="camera_qr",
        is_new_vpa=False,
        is_odd_hour=False,
    )
    resp, _ = evaluate_transaction(req, redis_svc, ml_svc)
    assert resp.transaction_id == "TXN_LOW_01"
    assert resp.risk_level == RiskTier.LOW
    assert resp.decision == "ALLOW"
    assert resp.intervention.type == "NONE"
    assert resp.intervention.cooling_seconds == 0


def test_medium_risk_triggers_30s_cooling_pause() -> None:
    redis_svc, ml_svc = _services()
    req = AnalyzeRequest(
        vpa="unknownperson@okaxis",
        amount=15000.0,
        intent_source="whatsapp",
        is_new_vpa=True,
        is_odd_hour=False,
    )
    resp, _ = evaluate_transaction(req, redis_svc, ml_svc)
    assert resp.risk_level == RiskTier.MEDIUM
    assert resp.decision == "CHALLENGE_COOLING_PAUSE"
    assert resp.intervention.type == "COOLING_PAUSE_30S"
    assert resp.intervention.cooling_seconds == 30


def test_high_risk_sim_swap_new_device_odd_hour() -> None:
    redis_svc, ml_svc = _services()
    req = AnalyzeRequest(
        vpa="urgentrefund@ybl",
        amount=45000.0,
        intent_source="whatsapp",
        is_new_vpa=True,
        sim_changed_24h=True,
        is_new_device=True,
        is_odd_hour=True,
    )
    resp, _ = evaluate_transaction(req, redis_svc, ml_svc)
    assert resp.risk_level == RiskTier.HIGH
    assert resp.decision == "BLOCK_RECOMMENDED"
    assert resp.intervention.type == "HIGH_RISK_WARNING"
    assert resp.intervention.cooling_seconds == 14400
    assert resp.risk_score > 0.75
    assert resp.score_breakdown["scoring_mode"] == "heuristic_fallback"


def test_blacklisted_vpa_forces_high_risk_block() -> None:
    redis_svc, ml_svc = _services()
    redis_svc.blacklist_vpa("knownscammer@oksbi", reason="confirmed_fraud")

    req = AnalyzeRequest(
        vpa="knownscammer@oksbi",
        amount=100.0,
        intent_source="camera_qr",
        is_new_vpa=False,
        is_odd_hour=False,
    )
    resp, _ = evaluate_transaction(req, redis_svc, ml_svc)
    assert resp.is_blacklisted is True
    assert resp.risk_level == RiskTier.HIGH
    assert resp.decision == "BLOCK_RECOMMENDED"
    assert resp.intervention.type == "HIGH_RISK_WARNING"
    assert resp.score_breakdown["override_applied"] is True
    assert resp.score_breakdown["override_reason"] == "BLACKLISTED_VPA"


def test_ml_score_not_double_counted_with_heuristic() -> None:
    redis_svc, ml_svc = _services()
    ml_svc.predict = lambda _features: (0.30, 0, 1.25, True)  # type: ignore[method-assign]

    req = AnalyzeRequest(
        vpa="normalshop@okaxis",
        amount=15000.0,
        intent_source="camera_qr",
        is_new_vpa=True,
        is_odd_hour=False,
    )
    resp, _ = evaluate_transaction(req, redis_svc, ml_svc)
    assert resp.ml_prediction.model_available is True
    assert resp.ml_prediction.fraud_probability == 0.30
    assert resp.ml_prediction.predicted_class == 0
    assert resp.ml_prediction.latency_ms == 1.25
    assert resp.risk_score == 0.30
    assert resp.risk_level == RiskTier.LOW
    assert resp.score_breakdown["scoring_mode"] == "onnx_ml_plus_non_ml_rules"


def test_ml_invalid_input_handled_gracefully() -> None:
    _, ml_svc = _services()
    ml_svc.model_available = True
    ml_svc.input_name = "float_input"
    ml_svc.session = object()  # type: ignore[assignment]
    prob, pred, lat, avail = ml_svc.predict({"amount": float("nan")})
    assert prob is None
    assert pred is None
    assert lat is None
    assert avail is True
