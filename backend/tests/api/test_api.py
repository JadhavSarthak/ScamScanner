"""Integration tests for FastAPI endpoints."""

from fastapi.testclient import TestClient

from app.services.ml.shap_service import get_shap_worker


def test_health_endpoints(client: TestClient) -> None:
    for path in ("/health", "/api/v1/health"):
        resp = client.get(path)
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] in ("healthy", "degraded")
        assert "dependencies" in body
        assert body["dependencies"]["database"]["healthy"] is True


def test_analyze_and_async_shap_audit(client: TestClient) -> None:
    payload = {
        "transaction_id": "TXN_10001",
        "upi_uri": "upi://pay?pa=besc0m@okaxis&pn=BESCOM&am=2400&cu=INR",
        "amount": 2400,
        "intent_source": "browser",
        "is_new_vpa": True,
        "sim_changed_24h": False,
        "is_new_device": False,
        "is_odd_hour": True,
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["transaction_id"] == "TXN_10001"
    assert data["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL")
    assert data["firewall_decision"] in ("WARN", "BLOCK")
    assert data["ml_prediction"]["status"] == "SCORED"
    assert data["explanation_status"] == "PENDING"
    assert "HIGH_BRAND_SIMILARITY_IMPERSONATION" in data["triggered_rules"]
    assert data["brand_analysis"]["matched_brand"] == "BESCOM"

    get_shap_worker().wait_until_empty(timeout=3.0)

    shap_resp = client.get("/api/v1/intelligence/shap/TXN_10001")
    assert shap_resp.status_code == 200
    shap_data = shap_resp.json()
    assert shap_data["tx_id"] == "TXN_10001"
    assert len(shap_data["top_features"]) <= 3


def test_forum_report_vote_and_redis_blacklist(client: TestClient) -> None:
    # Invalid VPA rejected
    bad_resp = client.post(
        "/api/v1/forum/reports",
        json={
            "vpa": "invalid-vpa-without-at",
            "category": "Digital Arrest",
            "description": "Invalid VPA format test.",
        },
    )
    assert bad_resp.status_code == 422

    # Unverified report (even with user-supplied UTR) must NOT auto-blacklist
    create_resp = client.post(
        "/api/v1/forum/reports",
        json={
            "vpa": "digitalarrest99@ybl",
            "category": "Digital Arrest",
            "description": "Impersonated CBI officer demanding immediate UPI transfer.",
            "reporter_handle": "citizen_01",
            "utr": "432198765432",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    report_id = created["id"]
    assert created["verified"] is False
    assert created["status"] == "pending"

    rep_before = client.get("/api/v1/forum/reputation/digitalarrest99@ybl")
    assert rep_before.status_code == 200
    assert rep_before.json()["is_blacklisted"] is False

    # Single report lookup
    get_resp = client.get(f"/api/v1/forum/reports/{report_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["vpa"] == "digitalarrest99@ybl"

    # Vote by voter_a, then duplicate vote rejected with 409
    r1 = client.post(
        f"/api/v1/forum/reports/{report_id}/vote",
        json={"voter_id": "voter_a"},
    )
    assert r1.status_code == 200
    dup = client.post(
        f"/api/v1/forum/reports/{report_id}/vote",
        json={"voter_id": "voter_a"},
    )
    assert dup.status_code == 409

    # Vote by voter_b reaches threshold (3) -> verified & blacklisted in Redis
    r2 = client.post(
        f"/api/v1/forum/reports/{report_id}/vote",
        json={"voter_id": "voter_b"},
    )
    assert r2.status_code == 200
    assert r2.json()["verified"] is True
    assert r2.json()["blacklisted_in_redis"] is True

    rep_resp = client.get("/api/v1/forum/reputation/digitalarrest99@ybl")
    assert rep_resp.status_code == 200
    assert rep_resp.json()["is_blacklisted"] is True
    assert rep_resp.json()["risk_status"] == "BLOCKED"


def test_simulate_mule_attack_endpoint(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/intelligence/simulate-mule",
        json={
            "source_vpa": "kingpin@okaxis",
            "target_vpas": ["m1@ybl", "m2@okicici", "m3@oksbi"],
            "amount": 60000.0,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["hops_recorded"] == 3
    assert data["velocity"]["is_mule_hopper"] is True
    assert len(data["downstream_frozen_vpas"]) == 3


def test_generate_and_download_1930_pdf(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/reports/1930",
        json={
            "incident_description": "Caller impersonated electricity board and sent a deceptive QR.",
            "amount": 24500.0,
            "receiver_vpa": "scamrefund@ybl",
            "utr": "432198765432",
            "incident_timestamp": "2026-12-22T14:10:00+05:30",
            "evidence_references": ["screenshot_qr.png", "sms_debit_alert.txt"],
            "risk_indicators": ["HOMOGLYPH_DETECTED"],
            "scam_category": "Fake Electricity Bill",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    report_id = data["id"]
    assert data["dossier_number"].startswith("1930-")
    assert "not an official I4C" in data["disclaimer"]
    # No tx_id provided -> SHAP summary must remain empty (never invented)
    assert data["shap_summary"] == []

    get_resp = client.get(f"/api/v1/reports/1930/{report_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["utr"] == "432198765432"

    pdf_resp = client.get(f"/api/v1/reports/1930/{report_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")


def test_intelligence_check_and_stats_no_pii(client: TestClient) -> None:
    client.post(
        "/api/v1/forum/reports",
        json={
            "vpa": "besc0mbill@okaxis",
            "category": "Fake Electricity Bill",
            "description": "Private victim note: called from +919999999999.",
            "reporter_handle": "secret_user_123",
            "utr": "998877665544",
        },
    )

    check_resp = client.get("/api/v1/intelligence/check/besc0mbill@okaxis")
    assert check_resp.status_code == 200
    body = check_resp.json()
    assert body["vpa"] == "besc0mbill@okaxis"
    assert body["reputation"] == "SUSPICIOUS"
    assert body["report_count"] == 1
    assert body["verification_status"] == "pending"
    assert body["threat_category"] == "Fake Electricity Bill"
    assert "HOMOGLYPH_DETECTED" in body["risk_indicators"]
    # Ensure no PII fields are exposed
    raw_text = str(body)
    assert "secret_user_123" not in raw_text
    assert "998877665544" not in raw_text
    assert "+919999999999" not in raw_text

    stats_resp = client.get("/api/v1/intelligence/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_scam_reports"] >= 1
    assert len(stats["top_threat_categories"]) >= 1


def test_security_controls_masking_xss_and_report_auth(
    client: TestClient, db_session, monkeypatch
) -> None:
    from app.core.config import get_settings
    from app.core.logging import mask_sensitive_log_text
    from app.database.models import BlacklistAuditLog

    # 1. Sensitive log masking
    masked = mask_sensitive_log_text(
        "UTR 432198765432 phone +919876543210 Bearer secretToken123"
    )
    assert "432198765432" not in masked
    assert "9876543210" not in masked
    assert "secretToken123" not in masked
    assert "********5432" in masked

    # 2. Malicious XSS forum submission rejected
    xss_resp = client.post(
        "/api/v1/forum/reports",
        json={
            "vpa": "xsstest@ybl",
            "category": "Phishing",
            "description": "<script>alert('xss')</script> malicious payload",
        },
    )
    assert xss_resp.status_code == 422

    # 3. Public forum masks full UTR
    rep_resp = client.post(
        "/api/v1/forum/reports",
        json={
            "vpa": "utrmask@ybl",
            "category": "KYC Update",
            "description": "Requested KYC fee via UPI.",
            "reporter_handle": "user_x",
            "utr": "123456789012",
        },
    )
    assert rep_resp.status_code == 201
    assert rep_resp.json()["utr"] == "********9012"
    rid = rep_resp.json()["id"]

    # 4. Community verification creates BlacklistAuditLog
    client.post(f"/api/v1/forum/reports/{rid}/vote", json={"voter_id": "v1"})
    client.post(f"/api/v1/forum/reports/{rid}/vote", json={"voter_id": "v2"})
    audit_row = (
        db_session.query(BlacklistAuditLog)
        .filter(BlacklistAuditLog.vpa == "utrmask@ybl")
        .first()
    )
    assert audit_row is not None
    assert audit_row.action == "BLACKLIST"

    # 5. Secure report download authorization when REQUIRE_API_KEY=true
    dossier = client.post(
        "/api/v1/reports/1930",
        json={
            "incident_description": "Scam transfer via fake link.",
            "amount": 5000.0,
            "receiver_vpa": "utrmask@ybl",
            "utr": "123456789012",
            "incident_timestamp": "2026-12-22T15:00:00+05:30",
        },
    ).json()
    dl_url = dossier["download_url"]

    monkeypatch.setenv("REQUIRE_API_KEY", "true")
    monkeypatch.setenv("API_KEY", "test-secret-api-key")
    get_settings.cache_clear()
    try:
        unauth = client.get(dl_url)
        assert unauth.status_code == 401

        auth = client.get(dl_url, headers={"X-API-Key": "test-secret-api-key"})
        assert auth.status_code == 200
        assert auth.content.startswith(b"%PDF")
    finally:
        monkeypatch.delenv("REQUIRE_API_KEY", raising=False)
        monkeypatch.delenv("API_KEY", raising=False)
        get_settings.cache_clear()
