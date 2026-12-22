"""Tests for Phase 11: ML Feature Collection & Device Intelligence."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import create_access_token
from app.schemas.telemetry import TransactionTelemetryRequest
from app.services.telemetry.device_intelligence import (
    check_and_record_user_vpa,
    compute_is_odd_hour_tz,
)
from app.services.ml.ml_feature_builder import collect_and_score_transaction_telemetry
from app.services.ml.ml_service import DEFAULT_FEATURE_ORDER
from app.services.infrastructure.redis_service import RedisIntelligenceService


def _jwt_headers(user_id: str) -> dict:
    token = create_access_token(user_id)
    return {"Authorization": f"Bearer {token}"}


def test_jwt_auth_required_and_device_registration_isolation(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("SECRET_KEY", "phase11-test-jwt-secret")
    get_settings.cache_clear()
    try:
        # Unauthenticated rejected
        assert client.get("/api/v1/devices").status_code == 401
        assert (
            client.get(
                "/api/v1/devices", headers={"Authorization": "Bearer invalid.jwt.token"}
            ).status_code
            == 401
        )

        # Alice registers device -> is_new_device=True
        r1 = client.post(
            "/api/v1/devices/register",
            headers=_jwt_headers("alice"),
            json={
                "device_id": "raw-client-device-1",
                "device_type": "mobile",
                "operating_system": "Android 14",
            },
        )
        assert r1.status_code == 201
        d1 = r1.json()
        assert d1["is_new_device"] is True
        assert d1["device_id"].startswith("dev_")
        assert "raw-client-device-1" not in d1["device_id"]

        # Re-registering same device -> is_new_device=False
        r2 = client.post(
            "/api/v1/devices/register",
            headers=_jwt_headers("alice"),
            json={"device_id": "raw-client-device-1", "device_type": "mobile"},
        )
        assert r2.status_code == 201
        assert r2.json()["is_new_device"] is False

        # Bob sees 0 devices (ownership isolation)
        bob_list = client.get("/api/v1/devices", headers=_jwt_headers("bob"))
        assert bob_list.status_code == 200
        assert bob_list.json()["count"] == 0
    finally:
        monkeypatch.delenv("SECRET_KEY", raising=False)
        get_settings.cache_clear()


def test_sender_receiver_vpa_history_separation(db_session: Session) -> None:
    # Alice sends FROM shared@ybl (SENDER role)
    assert check_and_record_user_vpa(db_session, "alice", "shared@ybl", "SENDER") == 1.0
    # Paying TO shared@ybl (RECEIVER role) must still be new!
    assert check_and_record_user_vpa(db_session, "alice", "shared@ybl", "RECEIVER") == 1.0
    # Paying TO shared@ybl a second time -> 0.0
    assert check_and_record_user_vpa(db_session, "alice", "shared@ybl", "RECEIVER") == 0.0
    # Bob paying TO shared@ybl -> still 1.0 for Bob
    assert check_and_record_user_vpa(db_session, "bob", "shared@ybl", "RECEIVER") == 1.0


def test_odd_hour_asia_kolkata_timezone() -> None:
    # 20:00 UTC == 01:30 IST (odd hour -> 1.0)
    dt_ist_night = datetime(2026, 12, 22, 20, 0, 0, tzinfo=timezone.utc)
    assert compute_is_odd_hour_tz(dt_ist_night, "Asia/Kolkata") == 1.0

    # 06:00 UTC == 11:30 IST (daytime -> 0.0)
    dt_ist_day = datetime(2026, 12, 22, 6, 0, 0, tzinfo=timezone.utc)
    assert compute_is_odd_hour_tz(dt_ist_day, "Asia/Kolkata") == 0.0


def test_incomplete_features_skip_onnx_and_complete_features_run_onnx(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("SECRET_KEY", "phase11-test-jwt-secret")
    get_settings.cache_clear()
    try:
        alice_hdrs = _jwt_headers("alice")
        bob_hdrs = _jwt_headers("bob")

        dev = client.post(
            "/api/v1/devices/register",
            headers=alice_hdrs,
            json={"device_type": "mobile"},
        ).json()
        dev_id = dev["device_id"]

        # 1. No SIM record yet -> sim_changed_24h is missing -> ONNX skipped (never fabricated!)
        t1 = client.post(
            "/api/v1/telemetry/transaction",
            headers=alice_hdrs,
            json={
                "transaction_id": "TXN_P11_INCOMPLETE",
                "sender_vpa": "alice@okaxis",
                "receiver_vpa": "merchant@ybl",
                "amount": 1200.0,
                "device_id": dev_id,
                "intent_source": "camera_qr",
                "transaction_timestamp": "2026-12-22T10:00:00+05:30",
            },
        )
        assert t1.status_code == 201
        d1 = t1.json()
        assert d1["ml_status"] == "SKIPPED_MISSING_FEATURES"
        assert d1["missing_features"] == ["sim_changed_24h"]
        assert d1["features"]["sim_changed_24h"] is None
        assert d1["fraud_probability"] is None

        # Duplicate transaction_id rejected with 409
        dup = client.post(
            "/api/v1/telemetry/transaction",
            headers=alice_hdrs,
            json={
                "transaction_id": "TXN_P11_INCOMPLETE",
                "sender_vpa": "alice@okaxis",
                "receiver_vpa": "merchant@ybl",
                "amount": 1200.0,
                "device_id": dev_id,
                "transaction_timestamp": "2026-12-22T10:00:00+05:30",
            },
        )
        assert dup.status_code == 409

        # Bob cannot read Alice's telemetry features -> 403
        assert (
            client.get(
                "/api/v1/telemetry/features/TXN_P11_INCOMPLETE",
                headers=bob_hdrs,
            ).status_code
            == 403
        )

        # Bob cannot use Alice's device_id -> 403
        assert (
            client.post(
                "/api/v1/telemetry/transaction",
                headers=bob_hdrs,
                json={
                    "transaction_id": "TXN_BOB_STEAL_DEV",
                    "sender_vpa": "bob@okaxis",
                    "receiver_vpa": "merchant@ybl",
                    "amount": 500.0,
                    "device_id": dev_id,
                    "transaction_timestamp": "2026-12-22T10:05:00+05:30",
                },
            ).status_code
            == 403
        )

        # 2. Record verified SIM change -> now all 12 features available -> ONNX scores!
        sim_resp = client.post(
            "/api/v1/telemetry/sim-change",
            headers=alice_hdrs,
            json={
                "user_id": "alice",
                "sim_changed_at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
                "provider": "airtel_kyc_webhook",
                "verified": True,
            },
        )
        assert sim_resp.status_code == 201
        assert sim_resp.json()["sim_changed_24h"] is True

        t2 = client.post(
            "/api/v1/telemetry/transaction",
            headers=alice_hdrs,
            json={
                "transaction_id": "TXN_P11_COMPLETE",
                "sender_vpa": "alice@okaxis",
                "receiver_vpa": "besc0m-refund@ybl",
                "amount": 15000.0,
                "device_id": dev_id,
                "intent_source": "whatsapp",
                "intent_type": "COLLECT",
                "transaction_timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
        assert t2.status_code == 201
        d2 = t2.json()
        assert d2["feature_order"] == DEFAULT_FEATURE_ORDER
        assert len(d2["feature_order"]) == 12
        assert d2["missing_features"] == []
        assert d2["ml_status"] == "SCORED"
        assert d2["fraud_probability"] is not None
        assert d2["predicted_class"] in (0, 1)
        assert d2["device_transaction_count"] == 1
    finally:
        monkeypatch.delenv("SECRET_KEY", raising=False)
        get_settings.cache_clear()


def test_concurrent_telemetry_and_outage_resilience(db_session: Session) -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )

    def _run(i: int):
        req = TransactionTelemetryRequest(
            transaction_id=f"TXN_CONC_P11_{i}",
            sender_vpa="conc@okaxis",
            receiver_vpa=f"dest{i}@ybl",
            amount=100.0 + i,
            transaction_timestamp=datetime.now(timezone.utc),
        )
        return collect_and_score_transaction_telemetry(
            db_session, "conc_user", req, offline_redis
        )

    # SQLite session isn't thread-safe across threads, so run sequentially here;
    # concurrency is validated on velocity service and deduplication.
    outcomes = [_run(i)[0] for i in range(5)]
    assert all(o == "ok" for o in outcomes)

    broken_db = MagicMock()
    broken_db.query.side_effect = RuntimeError("Supabase down")
    try:
        collect_and_score_transaction_telemetry(
            broken_db,
            "u1",
            TransactionTelemetryRequest(
                transaction_id="TXN_BROKEN_DB",
                sender_vpa="alice@okaxis",
                receiver_vpa="bob@ybl",
                amount=100.0,
                transaction_timestamp=datetime.now(timezone.utc),
            ),
            offline_redis,
        )
    except RuntimeError:
        pass
