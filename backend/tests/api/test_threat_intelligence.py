"""Tests for Phase 7: Crowdsourced Scam Reporting & Threat Intelligence Engine."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.models import (
    BlacklistAuditLog,
    ReportModeration,
    ThreatIntelligenceRecord,
)


def test_submit_threat_report_validation_and_no_auto_blacklist(
    client: TestClient,
) -> None:
    # Invalid VPA rejected
    bad_vpa = client.post(
        "/api/v1/threat-intelligence/reports",
        json={
            "vpa": "bad-vpa",
            "scam_category": "PHISHING",
            "description": "This should fail VPA validation.",
        },
    )
    assert bad_vpa.status_code == 422

    # Valid report stored as PENDING/unverified and NEVER auto-blacklisted
    ok = client.post(
        "/api/v1/threat-intelligence/reports",
        json={
            "vpa": "fakekyc99@ybl",
            "scam_category": "FAKE_KYC",
            "description": "Caller sent a fake KYC update link requesting UPI transfer.",
            "transaction_ref": "TXN_REF_01",
            "reporter_id": "citizen_a",
            "evidence_metadata": {"channel": "sms", "password": "should_be_stripped"},
        },
    )
    assert ok.status_code == 201
    data = ok.json()
    assert data["verification_status"] == "unverified"
    assert data["moderation_status"] == "PENDING"
    assert data["blacklisted_in_redis"] is False

    # Duplicate report from same reporter rejected
    dup = client.post(
        "/api/v1/threat-intelligence/reports",
        json={
            "vpa": "fakekyc99@ybl",
            "scam_category": "FAKE_KYC",
            "description": "Duplicate submission from same reporter.",
            "reporter_id": "citizen_a",
        },
    )
    assert dup.status_code == 409


def test_community_voting_guards_and_no_auto_verification(
    client: TestClient,
) -> None:
    rep = client.post(
        "/api/v1/threat-intelligence/reports",
        json={
            "vpa": "qrtrap22@okaxis",
            "scam_category": "QR_SCAM",
            "description": "Deceptive QR code claiming cashback reward.",
            "reporter_id": "orig_reporter",
        },
    )
    assert rep.status_code == 201
    report_id = rep.json()["id"]

    # Self-voting prevented
    self_v = client.post(
        f"/api/v1/threat-intelligence/reports/{report_id}/vote",
        json={"vote_type": "SUSPICIOUS", "voter_id": "orig_reporter"},
    )
    assert self_v.status_code == 403

    # Distinct voters cast SUSPICIOUS votes up to threshold (3)
    for idx in range(3):
        v = client.post(
            f"/api/v1/threat-intelligence/reports/{report_id}/vote",
            json={"vote_type": "SUSPICIOUS", "voter_id": f"voter_{idx}"},
        )
        assert v.status_code == 200

    # Duplicate vote prevented
    dup_v = client.post(
        f"/api/v1/threat-intelligence/reports/{report_id}/vote",
        json={"vote_type": "SUSPICIOUS", "voter_id": "voter_0"},
    )
    assert dup_v.status_code == 409

    # Legitimate vote from another voter
    legit_v = client.post(
        f"/api/v1/threat-intelligence/reports/{report_id}/vote",
        json={"vote_type": "LEGITIMATE", "voter_id": "voter_legit"},
    )
    assert legit_v.status_code == 200
    body = legit_v.json()
    assert body["suspicious_votes"] == 3
    assert body["legitimate_votes"] == 1
    assert body["verification_status"] == "community_consensus_pending_moderation"
    # Community consensus must NOT auto-blacklist or mark authoritatively verified
    assert body["authoritatively_verified"] is False
    assert body["blacklisted_in_redis"] is False


def test_moderation_workflow_and_redis_sync(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    rep = client.post(
        "/api/v1/threat-intelligence/reports",
        json={
            "vpa": "digitalarrest77@oksbi",
            "scam_category": "DIGITAL_ARREST",
            "description": "Impersonated law enforcement demanding immediate UPI settlement.",
            "reporter_id": "victim_77",
        },
    )
    assert rep.status_code == 201
    report_id = rep.json()["id"]

    monkeypatch.setenv("MODERATOR_API_KEY", "mod-secret-key")
    get_settings.cache_clear()
    try:
        # Unauthorized moderation rejected
        unauth = client.post(
            f"/api/v1/threat-intelligence/moderation/{report_id}",
            json={"action": "APPROVE", "moderator_id": "fake_mod"},
        )
        assert unauth.status_code == 403

        # Pending queue lists report for authorized moderator
        pending = client.get(
            "/api/v1/threat-intelligence/moderation/pending",
            headers={"X-API-Key": "mod-secret-key"},
        )
        assert pending.status_code == 200
        assert any(r["id"] == report_id for r in pending.json())

        # Moderator APPROVE syncs to ThreatIntelligenceRecord, audit logs & Redis
        mod = client.post(
            f"/api/v1/threat-intelligence/moderation/{report_id}",
            headers={"X-API-Key": "mod-secret-key"},
            json={
                "action": "APPROVE",
                "moderator_id": "mod_alice",
                "notes": "Verified digital arrest scam pattern.",
            },
        )
        assert mod.status_code == 200
        mod_data = mod.json()
        assert mod_data["new_status"] == "APPROVED"
        assert mod_data["synced_to_redis_blacklist"] is True

        assert (
            db_session.query(ThreatIntelligenceRecord)
            .filter(ThreatIntelligenceRecord.vpa == "digitalarrest77@oksbi")
            .first()
            is not None
        )
        assert (
            db_session.query(ReportModeration)
            .filter(ReportModeration.report_id == report_id)
            .first()
            is not None
        )
        assert (
            db_session.query(BlacklistAuditLog)
            .filter(BlacklistAuditLog.vpa == "digitalarrest77@oksbi")
            .first()
            is not None
        )

        # Lookup & Feed reflect approved threat
        lookup = client.get("/api/v1/threat-intelligence/lookup/digitalarrest77@oksbi")
        assert lookup.status_code == 200
        assert lookup.json()["is_confirmed_threat"] is True
        assert lookup.json()["redis_threat_active"] is True

        feed = client.get("/api/v1/threat-intelligence/feed")
        assert feed.status_code == 200
        assert any(i["vpa"] == "digitalarrest77@oksbi" for i in feed.json()["items"])
    finally:
        monkeypatch.delenv("MODERATOR_API_KEY", raising=False)
        get_settings.cache_clear()


def test_threat_report_rate_limiting(client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("FORUM_RATE_LIMIT_PER_MIN", "2")
    get_settings.cache_clear()
    try:
        for i in range(2):
            r = client.post(
                "/api/v1/threat-intelligence/reports",
                json={
                    "vpa": f"ratetest{i}@ybl",
                    "scam_category": "OTHER",
                    "description": "Testing report rate limit enforcement.",
                    "reporter_id": "burst_reporter",
                },
            )
            assert r.status_code == 201

        limited = client.post(
            "/api/v1/threat-intelligence/reports",
            json={
                "vpa": "ratetest99@ybl",
                "scam_category": "OTHER",
                "description": "Should trigger HTTP 429 rate limit.",
                "reporter_id": "burst_reporter",
            },
        )
        assert limited.status_code == 429
    finally:
        monkeypatch.delenv("FORUM_RATE_LIMIT_PER_MIN", raising=False)
        get_settings.cache_clear()
