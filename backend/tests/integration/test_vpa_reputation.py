"""Tests for Phase 2D: Redis VPA Reputation and Intelligence Engine."""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.models import VpaIntelligenceRecord
from app.schemas.vpa_reputation import VpaClassification
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.intelligence.vpa_reputation_engine import lookup_vpa_reputation


def test_existing_vpa_lookup_and_cache_miss_then_hit(
    client: TestClient, db_session: Session
) -> None:
    db_session.add(
        VpaIntelligenceRecord(
            vpa="verified.merchant@okaxis",
            classification="VERIFIED_SOURCE_RECORD",
            source="npci_partner_registry",
            source_verified=True,
        )
    )
    db_session.commit()

    # First lookup -> cache miss, queries Supabase and caches in Redis
    r1 = client.get("/api/v1/vpa-reputation/verified.merchant@okaxis")
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["classification"] == "VERIFIED_SOURCE_RECORD"
    assert d1["source_verified"] is True
    assert d1["source"] == "npci_partner_registry"
    assert d1["cache_hit"] is False

    # Second lookup -> Redis cache hit
    r2 = client.get("/api/v1/vpa-reputation/verified.merchant@okaxis")
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["classification"] == "VERIFIED_SOURCE_RECORD"
    assert d2["cache_hit"] is True


def test_unknown_vpa_lookup_not_marked_fraudulent(client: TestClient) -> None:
    resp = client.get("/api/v1/vpa-reputation/newperson99@okicici")
    assert resp.status_code == 200
    data = resp.json()
    assert data["classification"] == "UNKNOWN"
    assert data["source_verified"] is False
    assert data["is_blacklisted"] is False


def test_redis_unavailable_graceful_fallback(db_session: Session) -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    resp, valid = lookup_vpa_reputation(db_session, "someone@ybl", offline_redis)
    assert valid is True
    assert resp.redis_available is False
    assert resp.classification == VpaClassification.UNKNOWN


def test_supabase_unavailable_graceful_degradation() -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    broken_db = MagicMock()
    broken_db.query.side_effect = RuntimeError("Supabase connection lost")

    resp, valid = lookup_vpa_reputation(broken_db, "someone@ybl", offline_redis)
    assert valid is True
    assert resp.supabase_available is False
    assert "SUPABASE_UNAVAILABLE" in resp.warnings
    assert resp.classification == VpaClassification.UNKNOWN


def test_reputation_update_invalidates_cache_and_prevents_duplicates(
    client: TestClient,
) -> None:
    # Populate cache as UNKNOWN
    r0 = client.get("/api/v1/vpa-reputation/scamtarget@ybl")
    assert r0.status_code == 200
    assert r0.json()["classification"] == "UNKNOWN"
    assert client.get("/api/v1/vpa-reputation/scamtarget@ybl").json()["cache_hit"] is True

    # Submit unverified community report -> invalidates cache, sets SUSPICIOUS (never VERIFIED_SOURCE_RECORD)
    rep = client.post(
        "/api/v1/vpa-reputation/report",
        json={
            "vpa": "scamtarget@ybl",
            "category": "Phishing",
            "description": "Sent fake refund QR code.",
            "reporter_id": "reporter_1",
        },
    )
    assert rep.status_code == 201
    rep_data = rep.json()
    assert rep_data["classification"] == "SUSPICIOUS"
    assert rep_data["cache_invalidated"] is True
    assert rep_data["source_verified"] is False
    assert rep_data["blacklisted_in_redis"] is False

    # Next lookup must be a cache miss and reflect SUSPICIOUS
    r1 = client.get("/api/v1/vpa-reputation/scamtarget@ybl")
    assert r1.status_code == 200
    assert r1.json()["cache_hit"] is False
    assert r1.json()["classification"] == "SUSPICIOUS"
    assert r1.json()["community_report_count"] >= 1

    # Duplicate report from same reporter -> 409 Conflict
    dup = client.post(
        "/api/v1/vpa-reputation/report",
        json={
            "vpa": "scamtarget@ybl",
            "category": "Phishing",
            "description": "Duplicate attempt.",
            "reporter_id": "reporter_1",
        },
    )
    assert dup.status_code == 409


def test_unauthorized_confirmation_rejected_and_authorized_allowed(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("API_KEY", "phase2d-admin-key")
    get_settings.cache_clear()
    try:
        # Unauthenticated user trying to confirm global blacklist -> 403 Forbidden
        unauth = client.post(
            "/api/v1/vpa-reputation/report",
            json={
                "vpa": "confirmtest@okaxis",
                "category": "Digital Arrest",
                "description": "Unauthorized confirmation attempt.",
                "reporter_id": "anon_1",
                "confirm_threat": True,
            },
        )
        assert unauth.status_code == 403

        # Authenticated caller -> 201 Created + REPORTED_SCAM + blacklisted
        auth = client.post(
            "/api/v1/vpa-reputation/report",
            headers={"X-API-Key": "phase2d-admin-key"},
            json={
                "vpa": "confirmtest@okaxis",
                "category": "Digital Arrest",
                "description": "Verified cybercrime cell confirmation.",
                "reporter_id": "analyst_1",
                "confirm_threat": True,
            },
        )
        assert auth.status_code == 201
        assert auth.json()["classification"] == "REPORTED_SCAM"
        assert auth.json()["blacklisted_in_redis"] is True
    finally:
        monkeypatch.delenv("API_KEY", raising=False)
        get_settings.cache_clear()


def test_report_rate_limiting(client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("FORUM_RATE_LIMIT_PER_MIN", "2")
    get_settings.cache_clear()
    try:
        for idx in range(2):
            ok = client.post(
                "/api/v1/vpa-reputation/report",
                json={
                    "vpa": f"spamtarget{idx}@ybl",
                    "category": "Spam",
                    "description": "Rate limit test report.",
                    "reporter_id": "burst_user",
                },
            )
            assert ok.status_code == 201

        limited = client.post(
            "/api/v1/vpa-reputation/report",
            json={
                "vpa": "spamtarget99@ybl",
                "category": "Spam",
                "description": "Should be rate limited.",
                "reporter_id": "burst_user",
            },
        )
        assert limited.status_code == 429
    finally:
        monkeypatch.delenv("FORUM_RATE_LIMIT_PER_MIN", raising=False)
        get_settings.cache_clear()
