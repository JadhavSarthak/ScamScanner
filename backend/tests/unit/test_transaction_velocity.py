"""Tests for Phase 3: Transaction Velocity and Money-Mule Detection Engine."""

import time
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.schemas.transaction_velocity import (
    TransactionDirection,
    TransactionEventRequest,
)
from app.services.velocity.mule_detection import assess_mule_risk
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.velocity.transaction_velocity import TransactionVelocityService


def _make_isolated_velocity_service() -> TransactionVelocityService:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    return TransactionVelocityService(redis_service=offline_redis)


def test_normal_transaction_pattern() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()
    svc.record_transaction(
        TransactionEventRequest(
            transaction_id="TXN_NORM_1",
            sender_vpa="alice@okaxis",
            receiver_vpa="bob@ybl",
            amount=500.0,
            direction=TransactionDirection.OUTBOUND,
            event_timestamp=now,
        )
    )
    res = assess_mule_risk("alice@okaxis", velocity_service=svc, now_ts=now)
    assert res.risk_classification == "LOW"
    assert res.mule_risk_score < 0.40
    assert res.is_confirmed_fraud is False


def test_high_transaction_velocity_and_multiple_unique_receivers() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()
    for i in range(5):
        svc.record_transaction(
            TransactionEventRequest(
                transaction_id=f"TXN_BURST_{i}",
                sender_vpa="hub@okaxis",
                receiver_vpa=f"mule{i}@ybl",
                amount=10000.0,
                direction=TransactionDirection.OUTBOUND,
                event_timestamp=now + i * 0.5,
            )
        )
    res = assess_mule_risk("hub@okaxis", velocity_service=svc, now_ts=now + 3.0)
    assert res.velocity_features.txns_last_60s == 5
    assert res.velocity_features.unique_receivers_60s == 5
    assert "HIGH_TRANSACTION_VELOCITY_60S" in res.triggered_indicators
    assert "HIGH_RECEIVER_FAN_OUT" in res.triggered_indicators
    assert res.risk_classification in ("MEDIUM", "HIGH")


def test_rapid_inbound_outbound_forwarding() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()
    svc.record_transaction(
        TransactionEventRequest(
            transaction_id="TXN_IN_1",
            sender_vpa="victim@oksbi",
            receiver_vpa="relay@ybl",
            amount=50000.0,
            direction=TransactionDirection.INBOUND,
            event_timestamp=now,
        )
    )
    svc.record_transaction(
        TransactionEventRequest(
            transaction_id="TXN_OUT_1",
            sender_vpa="relay@ybl",
            receiver_vpa="cashout@okicici",
            amount=48000.0,
            direction=TransactionDirection.OUTBOUND,
            event_timestamp=now + 10.0,
        )
    )
    res = assess_mule_risk("relay@ybl", velocity_service=svc, now_ts=now + 11.0)
    assert res.velocity_features.inbound_to_outbound_delta_sec == 10.0
    assert res.velocity_features.amount_forwarding_ratio == 0.96
    assert "RAPID_INBOUND_TO_OUTBOUND_FORWARDING" in res.triggered_indicators
    assert res.is_confirmed_fraud is False


def test_repeated_transactions_detected() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()
    for i in range(3):
        svc.record_transaction(
            TransactionEventRequest(
                transaction_id=f"TXN_REP_{i}",
                sender_vpa="sender@ybl",
                receiver_vpa="same@okaxis",
                amount=4999.0,
                direction=TransactionDirection.OUTBOUND,
                event_timestamp=now + i,
            )
        )
    res = assess_mule_risk("sender@ybl", velocity_service=svc, now_ts=now + 5.0)
    assert res.velocity_features.repeated_transaction_count_5m == 2
    assert "REPEATED_RAPID_FORWARDING" in res.triggered_indicators


def test_duplicate_transaction_id_ignored() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()
    event = TransactionEventRequest(
        transaction_id="TXN_DUP_01",
        sender_vpa="user@ybl",
        receiver_vpa="shop@okaxis",
        amount=250.0,
        direction=TransactionDirection.OUTBOUND,
        event_timestamp=now,
    )
    r1 = svc.record_transaction(event)
    r2 = svc.record_transaction(event)
    assert r1.recorded is True
    assert r1.duplicate_ignored is False
    assert r2.recorded is False
    assert r2.duplicate_ignored is True
    assert r2.velocity_features.txns_last_60s == 1


def test_expired_sliding_window_events_pruned() -> None:
    svc = _make_isolated_velocity_service()
    old_ts = time.time() - 400.0  # older than 5m (300s)
    svc.record_transaction(
        TransactionEventRequest(
            transaction_id="TXN_OLD_1",
            sender_vpa="old@ybl",
            receiver_vpa="dest@okaxis",
            amount=1000.0,
            direction=TransactionDirection.OUTBOUND,
            event_timestamp=old_ts,
        )
    )
    features = svc.get_velocity_features("old@ybl", now_ts=time.time())
    assert features.txns_last_60s == 0
    assert features.txns_last_5m == 0
    assert features.unique_receivers_60s == 0


def test_invalid_transaction_amounts_and_redis_unavailable(client: TestClient) -> None:
    bad = client.post(
        "/api/v1/transactions/record",
        json={
            "transaction_id": "TXN_BAD_AMT",
            "sender_vpa": "a@ybl",
            "receiver_vpa": "b@okaxis",
            "amount": -50,
            "direction": "OUTBOUND",
        },
    )
    assert bad.status_code == 422

    # Unknown VPA lookup works cleanly even when Redis is unavailable
    unk = client.get("/api/v1/transactions/mule-risk/unknownuser@oksbi")
    assert unk.status_code == 200
    body = unk.json()
    assert body["risk_classification"] == "LOW"
    assert body["mule_risk_score"] == 0.0
    assert body["velocity_features"]["redis_available"] is False


def test_concurrent_transaction_events() -> None:
    svc = _make_isolated_velocity_service()
    now = time.time()

    def _send(i: int):
        return svc.record_transaction(
            TransactionEventRequest(
                transaction_id=f"TXN_CONC_{i}",
                sender_vpa="concurrent@ybl",
                receiver_vpa=f"recv{i}@okaxis",
                amount=100.0,
                direction=TransactionDirection.OUTBOUND,
                event_timestamp=now,
            )
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_send, range(10)))

    assert all(r.recorded for r in results)
    features = svc.get_velocity_features("concurrent@ybl", now_ts=now)
    assert features.txns_last_60s == 10
    assert features.unique_receivers_60s == 10


def test_transactions_endpoints_and_optional_analyze_integration(
    client: TestClient,
) -> None:
    rec = client.post(
        "/api/v1/transactions/record",
        json={
            "transaction_id": "TXN_API_1",
            "sender_vpa": "payer@ybl",
            "receiver_vpa": "payee@okaxis",
            "amount": 1200.0,
            "direction": "OUTBOUND",
        },
    )
    assert rec.status_code == 201
    assert rec.json()["recorded"] is True

    vel = client.get("/api/v1/transactions/velocity/payer@ybl")
    assert vel.status_code == 200
    assert vel.json()["txns_last_60s"] == 1

    analyze_resp = client.post(
        "/api/v1/analyze",
        json={
            "upi_uri": "upi://pay?pa=payee@okaxis&am=1200&cu=INR",
            "sender_vpa": "payer@ybl",
            "intent_source": "camera_qr",
        },
    )
    assert analyze_resp.status_code == 200
    assert analyze_resp.json()["transaction_intelligence"] is not None
    assert analyze_resp.json()["transaction_intelligence"]["vpa"] == "payer@ybl"
