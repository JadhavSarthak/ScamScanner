"""Unit tests for Redis threat intelligence and 60s mule-hopping detection."""

import time

from app.services.infrastructure.redis_service import RedisIntelligenceService


def _make_offline_redis_service() -> RedisIntelligenceService:
    # Point to an unused local port with short timeout so it deterministically uses fallback
    return RedisIntelligenceService(redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05)


def test_blacklist_and_freeze_vpa() -> None:
    svc = _make_offline_redis_service()
    assert svc.is_vpa_blacklisted("scam@okaxis") is False
    svc.blacklist_vpa("scam@okaxis", reason="digital_arrest")
    assert svc.is_vpa_blacklisted("scam@okaxis") is True

    assert svc.is_vpa_frozen("mule1@ybl") is False
    svc.freeze_vpa("mule1@ybl", reason="mule_hop")
    assert svc.is_vpa_frozen("mule1@ybl") is True


def test_temporary_reputation_and_txn_caches() -> None:
    svc = _make_offline_redis_service()
    svc.set_temporary_reputation(
        "suspect@ybl",
        status="temporary_warning",
        reason="pending_report",
        ttl_sec=60,
    )
    rep = svc.get_reputation_indicator("suspect@ybl")
    assert rep is not None
    assert rep["status"] == "temporary_warning"

    svc.store_txn_risk("tx_001", {"risk_score": 0.82, "risk_tier": "HIGH"})
    assert svc.get_txn_risk("tx_001")["risk_tier"] == "HIGH"

    svc.store_txn_shap("tx_001", {"top_features": [{"feature": "sim_changed_24h"}]})
    assert svc.get_txn_shap("tx_001")["top_features"][0]["feature"] == "sim_changed_24h"


def test_mule_hopping_triggers_downstream_freeze() -> None:
    svc = _make_offline_redis_service()
    now = time.time()
    svc.record_inbound("hub@okaxis", 50000.0, now_ts=now - 5.0)

    targets = ["mule1@ybl", "mule2@okicici", "mule3@oksbi"]
    metrics = None
    for idx, target in enumerate(targets):
        metrics = svc.record_and_get_velocity(
            sender_vpa="hub@okaxis",
            receiver_vpa=target,
            amount=45000.0,
            now_ts=now + idx * 0.2,
        )

    assert metrics is not None
    assert metrics.txns_last_60s == 3
    assert metrics.unique_receivers_60s == 3
    assert metrics.is_mule_hopper is True
    for target in targets:
        assert svc.is_vpa_frozen(target) is True
